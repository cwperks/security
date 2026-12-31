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
import java.net.SocketAddress;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import javax.net.ssl.SSLEngine;

import org.opensearch.rest.RestRequest.Method;

import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;

/**
 * Adapts gRPC request metadata to the security request interface.
 * Unsupported fields and concepts will throw exceptions to prevent unintended usage.
 */
public class GrpcRequest implements SecurityRequest {

    private final ServerCall<?, ?> serverCall;
    private final Map<String, List<String>> headers;

    public GrpcRequest(ServerCall<?, ?> serverCall, Metadata metadata) {
        this.serverCall = serverCall;
        this.headers = extractHeaders(metadata);
    }

    /**
     * @param metadata gRPC metadata object.
     * @return case-insensitive header map - excluding binary headers.
     */
    private Map<String, List<String>> extractHeaders(Metadata metadata) {
        Map<String, List<String>> headerMap = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (String key : metadata.keys()) {
            if (!key.endsWith("-bin")) { // Skip binary headers
                String value = metadata.get(Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER));
                if (value != null) {
                    headerMap.put(key, List.of(value));
                }
            }
        }
        return headerMap;
    }

    /**
     * @return HTTP header map for this request.
     */
    @Override
    public Map<String, List<String>> getHeaders() {
        return headers;
    }

    /**
     * Client certificate auth is not supported in this version.
     * This feature is still pending implementation.
     */
    @Override
    public SSLEngine getSSLEngine() {
        throw new UnsupportedOperationException("Client certificate authentication not supported for gRPC");
    }

    /**
     * gRPC does not support query parameters so there is essentially no distinction between URI and PATH.
     * Paths are based off of the service being invoked in gRPC and are named after the full service package name.
     * For example search requests use path "org.opensearch.protobufs.services.SearchService".
     */
    @Override
    public String path() {
        return serverCall.getMethodDescriptor().getFullMethodName();
    }

    @Override
    public String uri() {
        return serverCall.getMethodDescriptor().getFullMethodName();
    }

    private static final Map<String, Method> SERVICE_METHOD_MAP = Map.of(
        "grpc.health.v1.Health",
        Method.GET,
        "grpc.reflection.v1alpha.ServerReflection",
        Method.GET,
        "org.opensearch.protobufs.services.SearchService",
        Method.GET,
        "org.opensearch.protobufs.services.DocumentService",
        Method.POST
    );

    /**
     * Methods are a REST concept but in some cases used in audit logs.
     * To support this logging do best effort service to HTTP method conversion.
     * @return approximate HTTP method.
     */
    @Override
    public Method method() {
        String servicePath = path();

        return SERVICE_METHOD_MAP.entrySet()
            .stream()
            .filter(entry -> servicePath.contains(entry.getKey()))
            .map(Map.Entry::getValue)
            .findFirst()
            .orElse(Method.GET);
    }

    /**
     * @return client address.
     */
    @Override
    public Optional<InetSocketAddress> getRemoteAddress() {
        try {
            SocketAddress remoteAddr = serverCall.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
            if (remoteAddr instanceof InetSocketAddress) {
                return Optional.of((InetSocketAddress) remoteAddr);
            }
        } catch (Exception e) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * Query params are a REST concept and always empty for gRPC requests.
     */
    @Override
    public Map<String, String> params() {
        return Collections.emptyMap();
    }

    @Override
    public Set<String> getUnconsumedParams() {
        return Set.of();
    }

}
