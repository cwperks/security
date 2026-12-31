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

import org.apache.lucene.tests.util.LuceneTestCase;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.auditlog.AuditLog;
import org.opensearch.security.auth.BackendRegistry;
import org.opensearch.security.ssl.OpenSearchSecuritySSLPlugin;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.transport.grpc.spi.GrpcInterceptorProvider;

import io.grpc.Status;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class SecurityGrpcFilterTest extends LuceneTestCase {

    @Mock
    private BackendRegistry backendRegistry;

    @Mock
    private AuditLog auditLog;

    private SecurityGrpcFilter securityGrpcFilter;
    private ThreadContext threadContext;

    @Before
    public void setupSecurityGrpcFilter() {
        MockitoAnnotations.openMocks(this);
        securityGrpcFilter = new SecurityGrpcFilter();
        threadContext = new ThreadContext(Settings.EMPTY);
    }

    @Test
    public void testSecurityDisabledReturnsEmptyList() {
        Settings settings = Settings.builder().put(ConfigConstants.SECURITY_DISABLED, true).build();

        securityGrpcFilter.initNodeSettings(settings);
        List<GrpcInterceptorProvider.OrderedGrpcInterceptor> interceptors = securityGrpcFilter.getOrderedGrpcInterceptors(threadContext);

        assertTrue(interceptors.isEmpty());
    }

    @Test
    public void testSslOnlyReturnsEmptyList() {
        Settings settings = Settings.builder().put(ConfigConstants.SECURITY_SSL_ONLY, true).build();

        securityGrpcFilter.initNodeSettings(settings);
        List<GrpcInterceptorProvider.OrderedGrpcInterceptor> interceptors = securityGrpcFilter.getOrderedGrpcInterceptors(threadContext);

        assertTrue(interceptors.isEmpty());
    }

    @Test
    public void testNonNodeClientTypeReturnsEmptyList() {
        Settings settings = Settings.builder().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "transport").build();

        securityGrpcFilter.initNodeSettings(settings);
        List<GrpcInterceptorProvider.OrderedGrpcInterceptor> interceptors = securityGrpcFilter.getOrderedGrpcInterceptors(threadContext);

        assertTrue(interceptors.isEmpty());
    }

    @Test
    public void testNormalConfigurationReturnsInterceptor() {
        Settings settings = Settings.builder().put(OpenSearchSecuritySSLPlugin.CLIENT_TYPE, "node").build();

        securityGrpcFilter.initNodeSettings(settings);

        try {
            List<GrpcInterceptorProvider.OrderedGrpcInterceptor> interceptors = securityGrpcFilter.getOrderedGrpcInterceptors(
                threadContext
            );
            assertEquals(1, interceptors.size());
            interceptors.get(0).getInterceptor(); // This will throw due to uninitialized GuiceHolder
        } catch (Exception e) {
            assertTrue(e.getMessage().contains("GuiceHolder") || e instanceof NullPointerException);
        }
    }

    @Test
    public void testHttpToGrpcStatusMappings() {
        assertEquals(Status.Code.OK, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(200, "")).getCode());
        assertEquals(Status.Code.INVALID_ARGUMENT, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(400, "")).getCode());
        assertEquals(Status.Code.UNAUTHENTICATED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(401, "")).getCode());
        assertEquals(Status.Code.PERMISSION_DENIED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(403, "")).getCode());
        assertEquals(Status.Code.NOT_FOUND, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(404, "")).getCode());
        assertEquals(Status.Code.UNIMPLEMENTED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(405, "")).getCode());
        assertEquals(Status.Code.DEADLINE_EXCEEDED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(408, "")).getCode());
        assertEquals(Status.Code.ABORTED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(409, "")).getCode());
        assertEquals(Status.Code.OUT_OF_RANGE, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(413, "")).getCode());
        assertEquals(Status.Code.RESOURCE_EXHAUSTED, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(429, "")).getCode());
        assertEquals(Status.Code.INTERNAL, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(500, "")).getCode());
        assertEquals(Status.Code.UNAVAILABLE, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(503, "")).getCode());
        assertEquals(Status.Code.FAILED_PRECONDITION, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(411, "")).getCode());
        assertEquals(Status.Code.UNKNOWN, SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(999, "")).getCode());
        assertEquals(
            "Authentication failed",
            SecurityGrpcFilter.toGrpcStatus(new SecurityResponse(401, "Authentication failed")).getDescription()
        );
    }
}
