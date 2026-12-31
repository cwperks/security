/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.filter;

import java.util.regex.Matcher;
import javax.net.ssl.SSLEngine;

import org.opensearch.http.HttpChannel;
import org.opensearch.rest.RestRequest.Method;

import io.netty.handler.ssl.SslHandler;

import static org.opensearch.security.filter.SecurityRestFilter.HEALTH_SUFFIX;
import static org.opensearch.security.filter.SecurityRestFilter.PATTERN_PATH_PREFIX;
import static org.opensearch.security.filter.SecurityRestFilter.WHO_AM_I_SUFFIX;

public class SecurityRestUtils {
    static SSLEngine sslEngine(HttpChannel channel) {
        if (channel == null) {
            return null;
        }
        return channel.get("ssl_http", SslHandler.class)
            .map(SslHandler::engine)
            .or(() -> channel.get("ssl_engine", SSLEngine.class))
            .orElse(null);
    }

    public static String path(final String uri) {
        final int index = uri.indexOf('?');
        if (index >= 0) {
            return uri.substring(0, index);
        } else {
            return uri;
        }
    }

    public static boolean shouldSkipAuthentication(SecurityRequest request) {
        Matcher matcher = PATTERN_PATH_PREFIX.matcher(request.path());
        final String suffix = matcher.matches() ? matcher.group(2) : null;

        boolean shouldSkipAuthentication = (request.method() == Method.OPTIONS)
            || HEALTH_SUFFIX.equals(suffix)
            || WHO_AM_I_SUFFIX.equals(suffix);

        return shouldSkipAuthentication;
    }
}
