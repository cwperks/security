/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.node.Node;
import org.opensearch.rule.attribute_extractor.AttributeExtractor;
import org.opensearch.rule.autotagging.Attribute;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.user.User;
import org.opensearch.threadpool.ThreadPool;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class PrincipalExtractorTests {

    private ThreadPool threadPool;

    @Before
    public void setup() {
        threadPool = new ThreadPool(Settings.builder().put(Node.NODE_NAME_SETTING.getKey(), "name").build());
    }

    @After
    public void tearDown() {
        assertTrue(ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS));
    }

    @Test
    public void testGetAttribute() {
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool, user -> Set.of());
        Attribute attribute = extractor.getAttribute();
        assertEquals(PrincipalAttribute.PRINCIPAL, attribute);
    }

    @Test
    public void testLegacyUserInfoAloneDoesNotSupplyPrincipal() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "alice||all_access|");
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool, user -> {
            throw new AssertionError("Role mapping must not run without a request user");
        });
        assertTrue(principalValues(extractor).isEmpty());
    }

    @Test
    public void testUsesExactUserAndMappedRoles() {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User(" alice|smith\\").withRoles("backend_only"));
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER_INFO_THREAD_CONTEXT, "stale||stale_role|");
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool, user -> Set.of("analytics,read"));
        assertEquals(Set.of("username| alice|smith\\", "role|analytics,read"), principalValues(extractor));
    }

    @Test
    public void testReadsCurrentRequestUserAcrossContextChanges() throws Exception {
        ThreadContext threadContext = threadPool.getThreadContext();
        threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("alice"));
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool, user -> Set.of(user.getName() + "_role"));

        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            assertTrue(principalValues(extractor).isEmpty());
            threadContext.putTransient(ConfigConstants.OPENDISTRO_SECURITY_USER, new User("bob"));
            assertEquals(
                Set.of("username|bob", "role|bob_role"),
                threadPool.generic().submit(() -> principalValues(extractor)).get(10, TimeUnit.SECONDS)
            );
        }

        assertEquals(Set.of("username|alice", "role|alice_role"), principalValues(extractor));
    }

    @Test
    public void testCombinationStyle() {
        PrincipalExtractor extractor = new PrincipalExtractor(threadPool, user -> Set.of());
        assertEquals(AttributeExtractor.LogicalOperator.OR, extractor.getLogicalOperator());
    }

    private static Set<String> principalValues(PrincipalExtractor extractor) {
        return StreamSupport.stream(extractor.extract().spliterator(), false).collect(Collectors.toSet());
    }
}
