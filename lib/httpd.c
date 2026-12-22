/**
 *  Copyright (C) 2011-2012  Juho Vähä-Herttua
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *===================================================================
 * modified by fduncanh 2022-2026
 * modified for BearPortExpress 2026
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <stdbool.h>
#include <errno.h>

#include "httpd.h"
#include "netutils.h"
#include "http_request.h"
#include "compat.h"
#include "logger.h"
#include "utils.h"

static const char *typename[] = {
    [CONNECTION_TYPE_UNKNOWN] = "Unknown",
    [CONNECTION_TYPE_RAOP]    = "RAOP",
    [CONNECTION_TYPE_AIRPLAY] = "AirPlay",
    [CONNECTION_TYPE_PTTH]    = "AirPlay (reversed)",
    [CONNECTION_TYPE_HLS]     = "HLS"
};

struct http_connection_s {
    int connected;
    int socket_fd;
    void *user_data;
    connection_type_t type;
    http_request_t *request;
    int pending_remove;
    bool served;              /* it has sent at least one whole request */
    unsigned int last_used;   /* when it sent the latest, or connected: see httpd_s */

    /* What was read last. More requests may follow the one it completed, and
       those wait here for the next turn. */
    char buffer[8192];
    int buffer_len;
    int buffer_used;
};
typedef struct http_connection_s http_connection_t;

struct httpd_s {
    logger_t *logger;
    httpd_callbacks_t callbacks;
    int max_connections;
    int open_connections;
    http_connection_t *connections;
    char nohold;

    /* Goes up with every connection and every request, to tell which came
       first. Not the time of day, which jumps when the network sets it. */
    unsigned int uses;
    int accept_error;

    /* These variables only edited mutex locked */
    int running;
    int joined;
    thread_handle_t thread;
    mutex_handle_t run_mutex;

    /* Server fds for accepting connections */
    int server_fd4;
    int server_fd6;
};

const char *
httpd_get_connection_typename (connection_type_t type) {
  return typename[type];
}

int
httpd_get_connection_socket (httpd_t *httpd, void *user_data) {
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
	if (!connection->connected) {
            continue;
        }
        if (connection->user_data == user_data) {
            return connection->socket_fd;
        }
    }
    return -1;
}

int
httpd_set_connection_type (httpd_t *httpd, void *user_data, connection_type_t type) {
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
	if (!connection->connected) {
            continue;
        }
        if (connection->user_data == user_data) {
            connection->type = type;
            return i;
        }
    }
    return -1;
}
  
int
httpd_count_connection_type (httpd_t *httpd, connection_type_t type) {
    int count = 0;
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected) {
            continue;
        }
        if (connection->type == type) {
            count++;
        }
    }
    return count;
}

int
httpd_get_connection_socket_by_type (httpd_t *httpd, connection_type_t type, int instance){
    int count = 0;
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected) {
            continue;
        }
        if (connection->type == type) {
            count++;
            if (count == instance) {
                return connection->socket_fd;
            }
        }
    }
    return 0;
}

void *
httpd_get_connection_by_type (httpd_t *httpd, connection_type_t type, int instance){
    int count = 0;
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected) {
            continue;
        }
        if (connection->type == type) {
            count++;
            if (count == instance) {
                return connection->user_data;
            }
        }
    }
    return NULL;
}

#define MAX_CONNECTIONS 12  /* value used in AppleTV 3*/
httpd_t *
httpd_init(logger_t *logger, httpd_callbacks_t *callbacks, int nohold)
{
    httpd_t *httpd;
    assert(logger);
    assert(callbacks);

    /* Allocate the httpd_t structure */
    httpd = calloc(1, sizeof(httpd_t));
    if (!httpd) {
        return NULL;
    }

    httpd->nohold = (nohold ? 1 : 0);
    httpd->max_connections = MAX_CONNECTIONS;  
    httpd->connections = calloc(httpd->max_connections, sizeof(http_connection_t));
    if (!httpd->connections) {
        free(httpd);
        return NULL;
    }
    for (int i = 0; i < httpd->max_connections; i++) {
        httpd->connections[i].connected = 0;
        httpd->connections[i].socket_fd = -1;
        httpd->connections[i].user_data = NULL;
        httpd->connections[i].type = CONNECTION_TYPE_UNKNOWN;
        httpd->connections[i].request = NULL;
        httpd->connections[i].pending_remove = 0;
    }

    /* Use the logger provided */
    httpd->logger = logger;

    /* Save callback pointers */
    memcpy(&httpd->callbacks, callbacks, sizeof(httpd_callbacks_t));

    /* Initial status joined */
    httpd->running = 0;
    httpd->joined = 1;
    MUTEX_CREATE(httpd->run_mutex);

    return httpd;
}

void
httpd_destroy(httpd_t *httpd)
{
    if (httpd) {
        httpd_stop(httpd);
        MUTEX_DESTROY(httpd->run_mutex);
        free(httpd->connections);
        free(httpd);
    }
}

static void
httpd_remove_connection(httpd_t *httpd, http_connection_t *connection, int sock_err)
{
    int socket_fd = connection->socket_fd;
    if (sock_err) {
        logger_log(httpd->logger, LOGGER_ERR, "httpd: recv error %d on socket %d: %s",
                   sock_err, socket_fd, SOCKET_ERROR_STRING(sock_err));
    }
    if (connection->pending_remove) {
        logger_log(httpd->logger, LOGGER_DEBUG, "connection removal was requested");
        connection->pending_remove = 0;
    }
    if (connection->request) {
        http_request_destroy(connection->request);
        connection->request = NULL;
    }
    logger_log(httpd->logger, LOGGER_DEBUG, "removing connection type %s socket %d conn %p", typename[connection->type],
               socket_fd, connection->user_data);
    if (connection->user_data) {
        httpd->callbacks.conn_destroy(connection->user_data);
        connection->user_data = NULL;
    }
    if (socket_fd != -1) {
        if (!sock_err) {
            shutdown(socket_fd, SHUT_WR);
        }
        int ret = CLOSESOCKET(socket_fd);
        connection->socket_fd = -1;
        if (ret == -1) {
            logger_log(httpd->logger, LOGGER_ERR, "httpd error in CLOSESOCKET: %d %s", errno, SOCKET_ERROR_STRING(errno));
        } else {
            logger_log(httpd->logger, LOGGER_INFO, "Connection closed on socket %d", socket_fd);
        }
    }
    if (connection->connected) {
        connection->connected = 0;
        httpd->open_connections--;
    }
    connection->type = CONNECTION_TYPE_UNKNOWN;
}

static bool
httpd_has_session(httpd_t *httpd, http_connection_t *connection)
{
    return httpd->callbacks.conn_has_session && httpd->callbacks.conn_has_session(connection->user_data);
}

/* Whether some connection other than user_data's has a session. */
bool
httpd_has_other_session(httpd_t *httpd, void *user_data)
{
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (connection->connected && connection->user_data != user_data && httpd_has_session(httpd, connection)) {
            return true;
        }
    }
    return false;
}

/* Close every connection with a session, other than user_data's, and return
   how many there were. Only for the thread that serves the connections, from
   within a request: they are gone, and their threads with them, on return. */
int
httpd_remove_other_sessions(httpd_t *httpd, void *user_data)
{
    int count = 0;
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (connection->connected && connection->user_data != user_data && httpd_has_session(httpd, connection)) {
            httpd_remove_connection(httpd, connection, 0);
            count++;
        }
    }
    return count;
}

/* Every slot is taken and somebody new has called. Waiting for one to come
   free would let a device that opens connections and says nothing keep
   everyone else out, so give up the least useful one: first those that have
   never sent a whole request, then whichever has been quiet longest. One with
   a session is never given up, nor one that is part of an AirPlay video. */
static bool
httpd_make_room(httpd_t *httpd)
{
    http_connection_t *victim = NULL;
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected) {
            return true;
        }
        if ((connection->type != CONNECTION_TYPE_UNKNOWN && connection->type != CONNECTION_TYPE_RAOP) ||
            httpd_has_session(httpd, connection)) {
            continue;
        }
        if (!victim || (connection->served != victim->served ? !connection->served :
                        httpd->uses - connection->last_used > httpd->uses - victim->last_used)) {
            victim = connection;
        }
    }
    if (!victim) {
        return false;
    }
    logger_log(httpd->logger, LOGGER_INFO, "all %d connections are in use: closing the one on socket %d",
               httpd->max_connections, victim->socket_fd);
    httpd_remove_connection(httpd, victim, 0);
    return true;
}

static int
httpd_add_connection(httpd_t *httpd, int fd, unsigned char *local, int local_len, unsigned char *remote,
                     int remote_len, unsigned int zone_id)
{
    void *user_data;
    int i;

    if (!httpd_make_room(httpd)) {
        logger_log(httpd->logger, LOGGER_WARNING, "Max connections reached");
        return -1;
    }
    for (i=0; i<httpd->max_connections; i++) {
        if (!httpd->connections[i].connected) {
            break;
        }
    }
    user_data = httpd->callbacks.conn_init(httpd->callbacks.opaque, local, local_len, remote, remote_len, zone_id);
    if (!user_data) {
        logger_log(httpd->logger, LOGGER_ERR, "Error initializing HTTP request handler");
        return -1;
    }

    httpd->open_connections++;
    httpd->connections[i].socket_fd = fd;
    httpd->connections[i].connected = 1;
    httpd->connections[i].user_data = user_data;
    httpd->connections[i].pending_remove = 0;
    httpd->connections[i].served = false;
    httpd->connections[i].buffer_len = 0;
    httpd->connections[i].buffer_used = 0;
    httpd->connections[i].last_used = ++httpd->uses;
    httpd->connections[i].type = CONNECTION_TYPE_UNKNOWN;   //should not be necessary ...
    return 0;
}

static void
httpd_accept_connection(httpd_t *httpd, int server_fd, int is_ipv6)
{
    struct sockaddr_storage remote_saddr;
    socklen_t remote_saddrlen;
    struct sockaddr_storage local_saddr;
    socklen_t local_saddrlen;
    unsigned char *local, *remote;
    unsigned short port;
    unsigned int local_zone_id, remote_zone_id;
    int local_len, remote_len;
    int ret, fd;

    remote_saddrlen = sizeof(remote_saddr);
    fd = accept(server_fd, (struct sockaddr *)&remote_saddr, &remote_saddrlen);
    if (fd == -1) {
        /* The caller may have gone again, or this process may be out of
           sockets for now. Neither is a reason to stop serving: log a new
           error once, and pause, since the socket may still say "ready". */
        int sock_err = SOCKET_GET_ERROR();
        if (sock_err == SOCKET_ERRORNAME(EAGAIN) || sock_err == SOCKET_ERRORNAME(EWOULDBLOCK) ||
            sock_err == SOCKET_ERRORNAME(EINTR) || sock_err == SOCKET_ERRORNAME(ECONNABORTED)) {
            return;
        }
        if (sock_err != httpd->accept_error) {
            httpd->accept_error = sock_err;
            logger_log(httpd->logger, LOGGER_ERR, "httpd: error in accept (%s): %d %s", is_ipv6 ? "IPv6" : "IPv4",
                       sock_err, SOCKET_ERROR_STRING(sock_err));
        }
        sleepms(100);
        return;
    }
    httpd->accept_error = 0;

    if (netutils_set_nonblocking(fd) == -1) {
        logger_log(httpd->logger, LOGGER_ERR, "httpd: cannot use socket %d: %s", fd,
                   SOCKET_ERROR_STRING(SOCKET_GET_ERROR()));
        CLOSESOCKET(fd);
        return;
    }
    /* A paused client may have nothing to say for hours, so silence is no
       reason to close. This closes a connection whose other end is gone, and
       at about eight minutes it is slow, to give a sleeping phone time. */
    if (netutils_set_keepalive(fd, 300, 30, 6) == -1) {
        logger_log(httpd->logger, LOGGER_WARNING, "httpd: could not set keepalive on socket %d", fd);
    }

    local_saddrlen = sizeof(local_saddr);
    ret = getsockname(fd, (struct sockaddr *)&local_saddr, &local_saddrlen);
    if (ret == -1) {
        shutdown(fd, SHUT_RDWR);
        CLOSESOCKET(fd);
        return;
    }

    local = netutils_get_address(&local_saddr, &local_len, &local_zone_id, &port);   
    logger_log(httpd->logger, LOGGER_INFO, "Accepted %s client on socket %d, port %u",
               (is_ipv6 ? "IPv6"  : "IPv4"), fd, port);
    remote = netutils_get_address(&remote_saddr, &remote_len, &remote_zone_id, NULL);

    // is it correct that ipv6 link-local local and remote zone id should be the same, as asserted below? 
    if (local_zone_id != remote_zone_id) {
        logger_log(httpd->logger, LOGGER_INFO, "ipv6 zone_id mismatch: local_zone_id = %u, remote_zone_id = %u",
		   local_zone_id, remote_zone_id);
    }      
    assert (local_zone_id == remote_zone_id);

    ret = httpd_add_connection(httpd, fd, local, local_len, remote, remote_len, local_zone_id);
    if (ret == -1) {
        shutdown(fd, SHUT_RDWR);
        CLOSESOCKET(fd);
    }
}

bool
httpd_nohold(httpd_t *httpd) {
    return (httpd->nohold ? true: false);
}

void
httpd_remove_known_connections(httpd_t *httpd) {
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected || connection->type == CONNECTION_TYPE_UNKNOWN) {
            continue;
        }
        connection->pending_remove = 1;
    }
}

void
httpd_remove_connections_by_type(httpd_t *httpd, connection_type_t type) {
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (!connection->connected || connection->type != type) {
            continue;
        }
        connection->pending_remove = 1;
    }
}

/* Send a whole reply. Returns false if the client did not take it, and then
   the connection is of no more use.

   The sockets do not block, so a client that stops reading cannot stop the
   server. An RTSP reply is far smaller than a socket's buffer: if there is no
   room for one, the client has stopped reading, and is not waited for. A video
   player fetching a playlist may need a moment, and gets two seconds. */
static bool
httpd_send(httpd_t *httpd, http_connection_t *connection, const char *data, int datalen)
{
    bool may_wait = (connection->type != CONNECTION_TYPE_UNKNOWN && connection->type != CONNECTION_TYPE_RAOP);
    int written = 0;

    while (written < datalen) {
        int ret = send(connection->socket_fd, data + written, datalen - written, MSG_NOSIGNAL);
        if (ret >= 0) {
            written += ret;
            continue;
        }
        int sock_err = SOCKET_GET_ERROR();
        if (sock_err == SOCKET_ERRORNAME(EINTR)) {
            continue;
        }
        if (may_wait && (sock_err == SOCKET_ERRORNAME(EAGAIN) || sock_err == SOCKET_ERRORNAME(EWOULDBLOCK))) {
            struct pollfd pfd = { .fd = connection->socket_fd, .events = POLLOUT };
            if (POLLSOCKETS(&pfd, 1, 2000) > 0) {
                continue;
            }
        }
        logger_log(httpd->logger, LOGGER_ERR, "httpd error in sending data on socket %d: %d %s",
                   connection->socket_fd, sock_err, SOCKET_ERROR_STRING(sock_err));
        return false;
    }
    return true;
}

/* Answer the request that this connection has completed. */
static void
httpd_answer_request(httpd_t *httpd, http_connection_t *connection)
{
    http_response_t *response = NULL;

    /* At INFO, not behind logger_debug. Which requests a
       sender makes, and in what order, is the first question
       in every protocol problem this receiver has had, and
       DEBUG is unavailable on an image that ships log.tag=I
       and would print session keys if it were not. The two
       periodic requests are skipped so a running stream does
       not drown it: /feedback arrives about every two seconds
       and GET_PARAMETER polls the volume. */
    const char *method = http_request_get_method(connection->request);
    const char *url = http_request_get_url(connection->request);
    const char *protocol = http_request_get_protocol(connection->request);
    bool chatty = (url && strstr(url, "/feedback"))
                  || (method && !strcmp(method, "GET_PARAMETER"));
    if (!chatty) {
        logger_log(httpd->logger, LOGGER_INFO, "%s %s (%s) on socket %d",
                   method ? method : "?", url ? url : "?",
                   protocol ? protocol : "?", connection->socket_fd);
    }

    connection->served = true;
    connection->last_used = ++httpd->uses;
    httpd->callbacks.conn_request(connection->user_data, connection->request, &response);
    http_request_destroy(connection->request);
    connection->request = NULL;

    if (!response) {
        logger_log(httpd->logger, LOGGER_WARNING, "httpd didn't get response");
        return;
    }

    int datalen;
    const char *data = http_response_get_data(response, &datalen);
    bool keep = httpd_send(httpd, connection, data, datalen);
    if (keep && http_response_get_disconnect(response)) {
        logger_log(httpd->logger, LOGGER_INFO, "Disconnecting on software request");
        keep = false;
    }
    http_response_destroy(response);
    if (!keep) {
        httpd_remove_connection(httpd, connection, 0);
    }
}

/* Give a connection its turn: answer the next request it has already sent, or
   read once and answer one if that completes it. No more than one, since the
   others are waiting: a client that never stops sending, or that sends a
   hundred requests in one packet, does not get to go first with all of them. */
static void
httpd_serve_connection(httpd_t *httpd, http_connection_t *connection)
{
    if (connection->buffer_used == connection->buffer_len) {
        int ret = recv(connection->socket_fd, connection->buffer, sizeof(connection->buffer), 0);
        if (ret == 0) {
            logger_log(httpd->logger, LOGGER_DEBUG, "client closed connection on socket %d", connection->socket_fd);
            httpd_remove_connection(httpd, connection, 0);
            return;
        } else if (ret < 0) {
            int sock_err = SOCKET_GET_ERROR();
            if (sock_err != SOCKET_ERRORNAME(EAGAIN) && sock_err != SOCKET_ERRORNAME(EWOULDBLOCK) &&
                sock_err != SOCKET_ERRORNAME(EINTR)) {
                httpd_remove_connection(httpd, connection, sock_err);
            }
            return;
        }
        connection->buffer_len = ret;
        connection->buffer_used = 0;
    }
    char *data = connection->buffer + connection->buffer_used;
    int datalen = connection->buffer_len - connection->buffer_used;

    if (connection->type == CONNECTION_TYPE_PTTH) {
        /* this is a response from the client to a
         * GET /event reverse HTTP request from the server */
        if (logger_get_level(httpd->logger) >= LOGGER_DEBUG) {
            char *text = utils_data_to_text(data, datalen);
            logger_log(httpd->logger, LOGGER_DEBUG, "<<<< received response from client"
                       " (reversed HTTP = \"PTTH/1.0\") connection"
                       " on socket %d:\n%s\n", connection->socket_fd, text ? text : "");
            free(text);
        }
        connection->buffer_used = connection->buffer_len;
        return;
    }

    /* If not in the middle of request, allocate one */
    if (!connection->request) {
        connection->request = http_request_init();
        if (!connection->request) {
            logger_log(httpd->logger, LOGGER_ERR, "httpd: no memory for a request");
            httpd_remove_connection(httpd, connection, 0);
            return;
        }
    }

    connection->buffer_used += http_request_add_data(connection->request, data, datalen);
    if (http_request_has_error(connection->request)) {
        char *text = utils_data_to_text(data, datalen);
        logger_log(httpd->logger, LOGGER_ERR, "httpd error in parsing: %s\n%s\n%s",
                   http_request_get_error_name(connection->request),
                   http_request_get_error_description(connection->request),
                   text ? text : "");
        free(text);
        httpd_remove_connection(httpd, connection, 0);
    } else if (http_request_is_complete(connection->request)) {
        httpd_answer_request(httpd, connection);
    } else {
        logger_log(httpd->logger, LOGGER_DEBUG, "Request not complete, waiting for more data...");
    }
}

static void
httpd_log_connections(httpd_t *httpd)
{
    logger_log(httpd->logger, LOGGER_DEBUG,"\nhttpd: current connections:");
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];
        if (connection->connected) {
            logger_log(httpd->logger, LOGGER_DEBUG, "connection %d type %d socket %d  conn %p %s", i,
                       connection->type, connection->socket_fd,
                       connection->user_data, typename [connection->type]);
        }
    }
    logger_log(httpd->logger, LOGGER_DEBUG, " ");
}

static bool
httpd_should_run(httpd_t *httpd)
{
    MUTEX_LOCK(httpd->run_mutex);
    bool running = httpd->running;
    MUTEX_UNLOCK(httpd->run_mutex);
    return running;
}

static void
httpd_close_server_sockets(httpd_t *httpd)
{
    if (httpd->server_fd4 != -1) {
        shutdown(httpd->server_fd4, SHUT_RDWR);
        CLOSESOCKET(httpd->server_fd4);
        httpd->server_fd4 = -1;
    }
    if (httpd->server_fd6 != -1) {
        shutdown(httpd->server_fd6, SHUT_RDWR);
        CLOSESOCKET(httpd->server_fd6);
        httpd->server_fd6 = -1;
    }
}

/* One thread serves every connection, so nothing in this loop may wait for a
   client: whoever it waited for would hold up all the others. It ends only
   when httpd_stop asks it to, because nothing would start it again. */
static THREAD_RETVAL
httpd_thread(void *arg)
{
    httpd_t *httpd = arg;
    assert(httpd);
    bool logger_debug = (logger_get_level(httpd->logger) >= LOGGER_DEBUG);

    /* the two server sockets, and then one for each connection */
    struct pollfd pfds[2 + MAX_CONNECTIONS];

    while (httpd_should_run(httpd)) {
        bool more = false;  /* somebody's next request has been read already */
        memset(pfds, 0, sizeof(pfds));
        pfds[0].fd = httpd->server_fd4;
        pfds[1].fd = httpd->server_fd6;
        for (int i = 0; i < httpd->max_connections; i++) {
            http_connection_t *connection = &httpd->connections[i];
            if (connection->connected && connection->pending_remove) {
                httpd_remove_connection(httpd, connection, 0);
            }
            pfds[2 + i].fd = connection->connected ? connection->socket_fd : -1;
            more = more || (connection->connected && connection->buffer_used < connection->buffer_len);
        }
        for (int i = 0; i < 2 + httpd->max_connections; i++) {
            pfds[i].events = POLLIN;
        }

        /* once a second in any case, for pending_remove */
        int ready = POLLSOCKETS(pfds, 2 + httpd->max_connections, more ? 0 : 1000);
        if ((ready == 0 && !more) || !httpd_should_run(httpd)) {
            continue;
        } else if (ready < 0) {
            int sock_err = SOCKET_GET_ERROR();
            if (sock_err != SOCKET_ERRORNAME(EINTR)) {
                logger_log(httpd->logger, LOGGER_ERR,
                           "httpd error in poll: %d %s", sock_err, SOCKET_ERROR_STRING(sock_err));
                sleepms(1000);
            }
            continue;
        }

        for (int i = 0; i < httpd->max_connections; i++) {
            http_connection_t *connection = &httpd->connections[i];
            int fd = pfds[2 + i].fd;
            /* a request on another connection may have closed this one */
            if (fd == -1 || !connection->connected || connection->socket_fd != fd) {
                continue;
            }
            if (!pfds[2 + i].revents && connection->buffer_used == connection->buffer_len) {
                continue;
            }
            if (logger_debug) {
                httpd_log_connections(httpd);
            }
            logger_log(httpd->logger, LOGGER_DEBUG, "httpd receiving on socket %d, connection %d", fd, i);
            httpd_serve_connection(httpd, connection);
        }

        /* Newcomers last: whoever has already sent a request is served before
           a new connection can take a slot. */
        if (httpd->server_fd4 != -1 && pfds[0].revents) {
            httpd_accept_connection(httpd, httpd->server_fd4, 0);
        }
        if (httpd->server_fd6 != -1 && pfds[1].revents) {
            httpd_accept_connection(httpd, httpd->server_fd6, 1);
        }
    }

    /* Remove all connections that are still connected */
    for (int i = 0; i < httpd->max_connections; i++) {
        http_connection_t *connection = &httpd->connections[i];

        if (!connection->connected) {
            continue;
        }
        logger_log(httpd->logger, LOGGER_INFO, "Removing connection for socket %d", connection->socket_fd);
        httpd_remove_connection(httpd, connection, 0);
    }

    /* Close server sockets since they are not used any more */
    httpd_close_server_sockets(httpd);

    logger_log(httpd->logger, LOGGER_DEBUG, "Exiting httpd thread");

    return 0;
}

int
httpd_start(httpd_t *httpd, unsigned short *port)
{
    /* How many connection attempts are kept in queue */
    int backlog = 5;

    assert(httpd);
    assert(port);

    MUTEX_LOCK(httpd->run_mutex);
    if (httpd->running || !httpd->joined) {
        MUTEX_UNLOCK(httpd->run_mutex);
        return 0;
    }

    httpd->server_fd4 = netutils_init_socket(port, 0, 0);
    if (httpd->server_fd4 == -1) {
        logger_log(httpd->logger, LOGGER_ERR, "Error initialising socket %d", SOCKET_GET_ERROR());
        MUTEX_UNLOCK(httpd->run_mutex);
        return -1;
    }
    httpd->server_fd6 = netutils_init_socket(port, 1, 0);
        if (httpd->server_fd6 == -1) {
            logger_log(httpd->logger, LOGGER_WARNING, "Error initialising IPv6 socket %d", SOCKET_GET_ERROR());
            logger_log(httpd->logger, LOGGER_WARNING, "Continuing without IPv6 support");
        }

    if (httpd->server_fd4 != -1 && listen(httpd->server_fd4, backlog) == -1) {
        logger_log(httpd->logger, LOGGER_ERR, "Error listening to IPv4 socket");
        httpd_close_server_sockets(httpd);
        MUTEX_UNLOCK(httpd->run_mutex);
        return -2;
    }
    if (httpd->server_fd6 != -1 && listen(httpd->server_fd6, backlog) == -1) {
        logger_log(httpd->logger, LOGGER_ERR, "Error listening to IPv6 socket");
        httpd_close_server_sockets(httpd);
        MUTEX_UNLOCK(httpd->run_mutex);
        return -2;
    }
    /* a caller that has gone again before accept must not leave it waiting */
    if (netutils_set_nonblocking(httpd->server_fd4) == -1 ||
        (httpd->server_fd6 != -1 && netutils_set_nonblocking(httpd->server_fd6) == -1)) {
        logger_log(httpd->logger, LOGGER_WARNING, "could not make the server sockets non-blocking");
    }
    logger_log(httpd->logger, LOGGER_INFO, "Initialized server socket(s)");

    /* Set values correctly and create new thread */
    httpd->running = 1;
    httpd->joined = 0;
    THREAD_CREATE(httpd->thread, httpd_thread, httpd);
    if (!httpd->thread) {
        logger_log(httpd->logger, LOGGER_ERR, "Error starting the httpd thread");
        httpd->running = 0;
        httpd->joined = 1;
        httpd_close_server_sockets(httpd);
        MUTEX_UNLOCK(httpd->run_mutex);
        return -3;
    }
    MUTEX_UNLOCK(httpd->run_mutex);

    return 1;
}

int
httpd_is_running(httpd_t *httpd)
{
    int running;

    assert(httpd);

    MUTEX_LOCK(httpd->run_mutex);
    running = httpd->running || !httpd->joined;
    MUTEX_UNLOCK(httpd->run_mutex);

    return running;
}

void
httpd_stop(httpd_t *httpd)
{
    assert(httpd);

    MUTEX_LOCK(httpd->run_mutex);
    if (httpd->joined) {
        MUTEX_UNLOCK(httpd->run_mutex);
        return;
    }
    httpd->running = 0;
    /* Wake the thread. A listening socket that is shut down becomes ready at
       once on Linux; elsewhere the thread may take the rest of its second. */
    if (httpd->server_fd4 != -1) {
        shutdown(httpd->server_fd4, SHUT_RDWR);
    }
    MUTEX_UNLOCK(httpd->run_mutex);

    THREAD_JOIN(httpd->thread);

    MUTEX_LOCK(httpd->run_mutex);
    httpd->joined = 1;
    MUTEX_UNLOCK(httpd->run_mutex);
}
