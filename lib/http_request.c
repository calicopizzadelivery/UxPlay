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
 *==================================================================
 * modified by fduncanh 2021
 * modified for BearPortExpress 2026
 */

#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdio.h>

#include "http_request.h"
#include "llhttp/llhttp.h"

/* What one request may use, since anyone on the network can send one. The url
   and the headers share a limit, and each header counts for a little more than
   its text, so that many tiny ones cost as much as a few long ones. The body
   has to hold a cover picture, the largest thing a client posts. */
#define MAX_HEAD_SIZE   (64 * 1024)
#define HEADER_OVERHEAD 64
#define MAX_BODY_SIZE   (16 * 1024 * 1024)

struct http_request_s {
    llhttp_t parser;
    llhttp_settings_t parser_settings;

    const char *method;
    char *url;
    char protocol[9];
    size_t protocol_len;
    size_t version_len;

    char **headers;
    int headers_size;
    int headers_index;
    size_t head_size;

    char *data;
    size_t datalen;
    size_t data_size;

    int complete;
};

/* The parser hands over the text in pieces, split wherever the network split
   it, so every callback below appends to what it already has. */

static int
refuse(llhttp_t *parser, const char *reason)
{
    llhttp_set_error_reason(parser, reason);
    return HPE_USER;
}

static int
append_text(llhttp_t *parser, char **text, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    if (length > MAX_HEAD_SIZE - request->head_size) {
        return refuse(parser, "request headers too large");
    }
    request->head_size += length;

    size_t len = *text ? strlen(*text) : 0;
    char *new_text = realloc(*text, len + length + 1);
    if (!new_text) {
        return refuse(parser, "out of memory");
    }
    memcpy(new_text + len, at, length);
    new_text[len + length] = '\0';
    *text = new_text;
    return 0;
}

static int
on_url(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;
    return append_text(parser, &request->url, at, length);
}

/* protocol holds "HTTP/1.1" or "RTSP/1.0": four letters, a slash that
   http_request_init has written, and three characters of version */
static int
on_protocol(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    if (length > 4 - request->protocol_len) {
        return refuse(parser, "protocol name too long");
    }
    memcpy(request->protocol + request->protocol_len, at, length);
    request->protocol_len += length;
    return 0;
}

static int
on_version(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    if (length > 3 - request->version_len) {
        return refuse(parser, "protocol version too long");
    }
    memcpy(request->protocol + 5 + request->version_len, at, length);
    request->version_len += length;
    return 0;
}

static int
on_header_field(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    /* Check if our index is a value */
    if (request->headers_index % 2 == 1) {
        request->headers_index++;
    }

    /* Allocate space for new field-value pair */
    if (request->headers_index == request->headers_size) {
        if (HEADER_OVERHEAD > MAX_HEAD_SIZE - request->head_size) {
            return refuse(parser, "too many request headers");
        }
        request->head_size += HEADER_OVERHEAD;

        char **new_headers = realloc(request->headers, (request->headers_size + 2) * sizeof(char *));
        if (!new_headers) {
            return refuse(parser, "out of memory");
        }
        request->headers = new_headers;
        request->headers[request->headers_size++] = NULL;
        request->headers[request->headers_size++] = NULL;
    }

    return append_text(parser, &request->headers[request->headers_index], at, length);
}

static int
on_header_value(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    /* Check if our index is a field */
    if (request->headers_index % 2 == 0) {
        request->headers_index++;
    }
    if (request->headers_index >= request->headers_size) {
        return refuse(parser, "header value without a name");
    }

    return append_text(parser, &request->headers[request->headers_index], at, length);
}

static int
on_body(llhttp_t *parser, const char *at, size_t length)
{
    http_request_t *request = parser->data;

    if (length > MAX_BODY_SIZE - request->datalen) {
        return refuse(parser, "request body too large");
    }

    /* one more than the data, for a terminating null */
    size_t needed = request->datalen + length + 1;
    if (needed > request->data_size) {
        size_t new_size = request->data_size ? request->data_size : 1024;
        while (new_size < needed) {
            new_size *= 2;
        }
        char *new_data = realloc(request->data, new_size);
        if (!new_data) {
            return refuse(parser, "out of memory");
        }
        request->data = new_data;
        request->data_size = new_size;
    }

    memcpy(request->data + request->datalen, at, length);
    request->datalen += length;
    request->data[request->datalen] = '\0';
    return 0;
}

static int
on_message_complete(llhttp_t *parser)
{
    http_request_t *request = parser->data;

    request->method = llhttp_method_name(request->parser.method);
    request->complete = 1;

    /* give back what the last doubling did not need */
    if (request->data) {
        char *new_data = realloc(request->data, request->datalen + 1);
        if (new_data) {
            request->data = new_data;
            request->data_size = request->datalen + 1;
        }
    }

    /* Stop here: whatever follows is the client's next request, which gets a
       parser of its own. See http_request_add_data. */
    return HPE_PAUSED;
}

http_request_t *
http_request_init(void)
{
    http_request_t *request = calloc(1, sizeof(http_request_t));
    if (!request) {
        return NULL;
    }

    llhttp_settings_init(&request->parser_settings);
    request->parser_settings.on_url = &on_url;
    request->parser_settings.on_protocol = &on_protocol;
    request->parser_settings.on_version = &on_version;
    request->parser_settings.on_header_field = &on_header_field;
    request->parser_settings.on_header_value = &on_header_value;
    request->parser_settings.on_body = &on_body;
    request->parser_settings.on_message_complete = &on_message_complete;

    llhttp_init(&request->parser, HTTP_REQUEST, &request->parser_settings);
    request->parser.data = request;
    request->protocol[4] = '/';
    return request;
}

void
http_request_destroy(http_request_t *request)
{
    if (request) {
        free(request->url);
        for (int i = 0; i < request->headers_size; i++) {
            free(request->headers[i]);
        }
        free(request->headers);
        free(request->data);
        free(request);
    }
}

/* Returns how many of the bytes belong to this request. A client may send its
   next request without waiting for the answer, so one read can hold the end of
   one and the start of another; the caller hands the rest to a new request. */
int
http_request_add_data(http_request_t *request, const char *data, int datalen)
{
    assert(request);

    if (llhttp_execute(&request->parser, data, datalen) == HPE_OK) {
        return datalen;
    }
    const char *end = llhttp_get_error_pos(&request->parser);
    return (end >= data && end <= data + datalen) ? (int) (end - data) : datalen;
}

int
http_request_is_complete(http_request_t *request)
{
    assert(request);
    return request->complete;
}

int
http_request_has_error(http_request_t *request)
{
    assert(request);
    /* a complete request has paused its parser, which is no error */
    return (!request->complete && llhttp_get_errno(&request->parser) != HPE_OK);
}

const char *
http_request_get_error_name(http_request_t *request)
{
    assert(request);
    return llhttp_errno_name(llhttp_get_errno(&request->parser));
}

const char *
http_request_get_error_description(http_request_t *request)
{
    assert(request);
    return llhttp_get_error_reason(&request->parser);
}

const char *
http_request_get_method(http_request_t *request)
{
    assert(request);
    return request->method;
}

const char *
http_request_get_url(http_request_t *request)
{
    assert(request);
    return request->url;
}

const char *
http_request_get_protocol(http_request_t *request)
{
    assert(request);
    return request->protocol;
}

const char *
http_request_get_header(http_request_t *request, const char *name)
{
    assert(request);

    for (int i = 0; i < request->headers_size; i += 2) {
        if (request->headers[i] && !strcmp(request->headers[i], name)) {
            return request->headers[i+1];
        }
    }
    return NULL;
}

size_t
http_request_header_get_size(http_request_t *request, int *num_fields, size_t *max_field_len, size_t *max_value_len) {
    size_t total = 0;
    size_t max_len[2] = { 0, 0 };   /* of the names, and of the values */

    for (int i = 0; i < request->headers_size; i++) {
        size_t len = request->headers[i] ? strlen(request->headers[i]) : 0;
        total += len;
        if (len > max_len[i % 2]) {
            max_len[i % 2] = len;
        }
    }
    if (num_fields) {
        *num_fields = request->headers_size / 2;
    }
    if (max_field_len) {
        *max_field_len = max_len[0];
    }
    if (max_value_len) {
        *max_value_len = max_len[1];
    }
    return total;
}

const char *
http_request_get_data(http_request_t *request, int *datalen)
{
    assert(request);
    if (datalen) {
        *datalen = (int) request->datalen;   /* at most MAX_BODY_SIZE */
    }
    return request->data;
}

int 
http_request_get_header_string(http_request_t *request, char **header_str)
{
    if(!request || request->headers_size == 0) {
        *header_str = NULL;
        return 0;
    }
    int len = 0;
    for (int i = 0; i < request->headers_size; i++) {
        len += request->headers[i] ? strlen(request->headers[i]) : 0;
        if (i % 2 == 0) {
            len += 2;
        } else {
            len++;
        }
    }
    char *str = (char *) calloc(len+1, sizeof(char));
    *header_str = str;
    if (!str) {
        return 0;
    }
    char *p = str;
    int n = len + 1;
    for (int i = 0; i < request->headers_size; i++) {
        const char *header = request->headers[i] ? request->headers[i] : "";
        int hlen = strlen(header);
        snprintf(p, n, "%s", header);
        n -= hlen;
        p += hlen;
        if (i % 2 == 0) {
            snprintf(p, n, ": ");
            n -= 2;
            p += 2;
        } else {
            snprintf(p, n, "\n");
            n--;
            p++;
        }
    }
    assert(p == &(str[len]));
    return len;
}
