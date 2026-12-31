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

import java.net.InetSocketAddress;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import javax.net.ssl.SSLEngine;

import com.google.common.base.Supplier;
import com.google.common.base.Suppliers;

import org.opensearch.http.HttpChannel;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.rest.RestUtils;

import io.netty.handler.codec.http.HttpRequest;

/**
 * Wraps the functionality of HttpRequest for use in the security plugin
 */
public final class NettyRequest implements SecurityRequest {

    private final HttpRequest underlyingRequest;
    private final HttpChannel underlyingChannel;
    private final Supplier<CheckedAccessMap> parameters = Suppliers.memoize(() -> new CheckedAccessMap(params(uri())));

    NettyRequest(final HttpRequest request, final HttpChannel channel) {
        this.underlyingRequest = request;
        this.underlyingChannel = channel;
    }

    @Override
    public Map<String, List<String>> getHeaders() {
        final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        underlyingRequest.headers().forEach(h -> headers.put(h.getKey(), List.of(h.getValue())));
        return headers;
    }

    @Override
    public SSLEngine getSSLEngine() {
        return SecurityRestUtils.sslEngine(underlyingChannel);
    }

    @Override
    public String path() {
        String rawPath = SecurityRestUtils.path(underlyingRequest.uri());
        return RestUtils.decodeComponent(rawPath);
    }

    @Override
    public Method method() {
        return Method.valueOf(underlyingRequest.method().name());
    }

    @Override
    public Optional<InetSocketAddress> getRemoteAddress() {
        return Optional.ofNullable(this.underlyingChannel.getRemoteAddress());
    }

    @Override
    public String uri() {
        return underlyingRequest.uri();
    }

    @Override
    public Map<String, String> params() {
        return parameters.get();
    }

    @Override
    public Set<String> getUnconsumedParams() {
        return parameters.get().accessedKeys();
    }

    private static Map<String, String> params(String uri) {
        final Map<String, String> params = new HashMap<>();
        final int index = uri.indexOf('?');
        if (index >= 0) {
            try {
                RestUtils.decodeQueryString(uri, index + 1, params);
            } catch (IllegalArgumentException ignored) {
                // Leave malformed query strings for REST dispatch to reject.
                return Collections.emptyMap();
            }
        }

        return params;
    }

    /** Records access of any keys if explicitly requested from this map */
    private static class CheckedAccessMap extends HashMap<String, String> {
        private final Set<String> accessedKeys = new HashSet<>();

        public CheckedAccessMap(final Map<String, String> map) {
            super(map);
        }

        @Override
        public String get(final Object key) {
            // Never noticed this about java's map interface the getter is not generic
            if (key instanceof String) {
                accessedKeys.add((String) key);
            }
            return super.get(key);
        }

        public Set<String> accessedKeys() {
            return accessedKeys;
        }
    }
}
