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

import java.util.List;
import java.util.Map;

import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Test;

import org.opensearch.rest.RestRequest;

import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.ServerCall;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class GrpcRequestTest extends LuceneTestCase {

    private static class TestMarshaller<T> implements MethodDescriptor.Marshaller<T> {
        @Override
        public java.io.InputStream stream(T value) {
            return new java.io.ByteArrayInputStream(new byte[0]);
        }

        @Override
        public T parse(java.io.InputStream stream) {
            return null;
        }
    }

    private ServerCall<Object, Object> createMockServerCall(String methodName) {
        @SuppressWarnings("unchecked")
        ServerCall<Object, Object> serverCall = mock(ServerCall.class);

        // Create a real MethodDescriptor instead of mocking
        MethodDescriptor<Object, Object> methodDescriptor = MethodDescriptor.newBuilder()
            .setType(MethodDescriptor.MethodType.UNARY)
            .setFullMethodName(methodName)
            .setRequestMarshaller(new TestMarshaller<>())
            .setResponseMarshaller(new TestMarshaller<>())
            .build();

        when(serverCall.getMethodDescriptor()).thenReturn(methodDescriptor);
        return serverCall;
    }

    @Test
    public void testHeaderExtraction() {
        ServerCall<Object, Object> serverCall = createMockServerCall("org.opensearch.protobufs.services.DocumentService/Bulk");

        Metadata metadata = new Metadata();
        Metadata.Key<String> authKey = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
        Metadata.Key<String> jwtKey = Metadata.Key.of("jwt-auth", Metadata.ASCII_STRING_MARSHALLER);
        metadata.put(authKey, "Bearer token123");
        metadata.put(jwtKey, "Bearer jwt456");

        // Create GrpcRequest
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        // Test header extraction
        Map<String, List<String>> headers = request.getHeaders();
        assertNotNull(headers);
        assertEquals("Bearer token123", headers.get("authorization").get(0));
        assertEquals("Bearer jwt456", headers.get("jwt-auth").get(0));

        // Test header() method
        assertEquals("Bearer token123", request.header("authorization"));
        assertEquals("Bearer jwt456", request.header("jwt-auth"));
    }

    @Test
    public void testHeaderExtractionCaseInsensitive() {
        ServerCall<Object, Object> serverCall = createMockServerCall("org.opensearch.protobufs.services.DocumentService/Bulk");

        Metadata metadata = new Metadata();
        Metadata.Key<String> authKey = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
        Metadata.Key<String> contentKey = Metadata.Key.of("content-type", Metadata.ASCII_STRING_MARSHALLER);
        Metadata.Key<String> customKey = Metadata.Key.of("x-custom-header", Metadata.ASCII_STRING_MARSHALLER);
        metadata.put(authKey, "Bearer mytoken123");
        metadata.put(contentKey, "application/json");
        metadata.put(customKey, "custom-value");

        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals("Bearer mytoken123", request.header("authorization"));
        assertEquals("Bearer mytoken123", request.header("Authorization"));
        assertEquals("Bearer mytoken123", request.header("AUTHORIZATION"));
        assertEquals("Bearer mytoken123", request.header("AuThOrIzAtIoN"));

        assertEquals("application/json", request.header("content-type"));
        assertEquals("application/json", request.header("Content-Type"));
        assertEquals("application/json", request.header("CONTENT-TYPE"));

        assertEquals("custom-value", request.header("x-custom-header"));
        assertEquals("custom-value", request.header("X-Custom-Header"));
        assertEquals("custom-value", request.header("X-CUSTOM-HEADER"));
    }

    @Test
    public void testPathAndUri() {
        ServerCall<Object, Object> serverCall = createMockServerCall("org.opensearch.protobufs.services.DocumentService/Bulk");

        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals("org.opensearch.protobufs.services.DocumentService/Bulk", request.path());
        assertEquals("org.opensearch.protobufs.services.DocumentService/Bulk", request.uri());
    }

    @Test(expected = UnsupportedOperationException.class)
    public void testGetSSLEngineThrowsException() {
        ServerCall<Object, Object> serverCall = createMockServerCall("test.Service/Method");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        request.getSSLEngine();
    }

    @Test
    public void testMethodForSearchService() {
        ServerCall<Object, Object> serverCall = createMockServerCall("org.opensearch.protobufs.services.SearchService/Search");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals(RestRequest.Method.GET, request.method());
    }

    @Test
    public void testMethodForDocumentService() {
        ServerCall<Object, Object> serverCall = createMockServerCall("org.opensearch.protobufs.services.DocumentService/Bulk");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals(RestRequest.Method.POST, request.method());
    }

    @Test
    public void testMethodForHealthService() {
        ServerCall<Object, Object> serverCall = createMockServerCall("grpc.health.v1.Health/Check");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals(RestRequest.Method.GET, request.method());
    }

    @Test
    public void testMethodForUnknownService() {
        ServerCall<Object, Object> serverCall = createMockServerCall("unknown.Service/Method");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertEquals(RestRequest.Method.GET, request.method());
    }

    @Test
    public void testEmptyParams() {
        ServerCall<Object, Object> serverCall = createMockServerCall("test.Service/Method");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertTrue(request.params().isEmpty());
        assertTrue(request.getUnconsumedParams().isEmpty());
    }

    @Test
    public void testRemoteAddressEmpty() {
        ServerCall<Object, Object> serverCall = createMockServerCall("test.Service/Method");
        Metadata metadata = new Metadata();
        GrpcRequest request = new GrpcRequest(serverCall, metadata);

        assertTrue(request.getRemoteAddress().isEmpty());
    }

    @Test
    public void testSecurityRequestFactory() {
        ServerCall<Object, Object> serverCall = createMockServerCall("test.Service/Method");

        Metadata metadata = new Metadata();
        Metadata.Key<String> testKey = Metadata.Key.of("test-header", Metadata.ASCII_STRING_MARSHALLER);
        metadata.put(testKey, "test-value");

        // Test factory method
        SecurityRequest request = SecurityRequestFactory.from(serverCall, metadata);

        assertNotNull(request);
        assertTrue(request instanceof GrpcRequest);
        assertEquals("test.Service/Method", request.path());
        assertEquals("test-value", request.header("test-header"));
    }
}
