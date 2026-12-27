/*
* Copyright OpenSearch Contributors
* SPDX-License-Identifier: Apache-2.0
*
* The OpenSearch Contributors require contributions made to
* this file be licensed under the Apache-2.0 license or a
* compatible open source license.
*
*/
package org.opensearch.security.http;

import java.security.KeyPair;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.test.framework.AuthorizationBackend;
import org.opensearch.test.framework.AuthzDomain;
import org.opensearch.test.framework.JwtConfigBuilder;
import org.opensearch.test.framework.TestSecurityConfig;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;

import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;

public class JwtAuthorizationCacheTest {
    private static final KeyPair KEYS = Keys.keyPairFor(SignatureAlgorithm.RS256);
    private static final List<String> SUBJECT = List.of("username");
    private static final List<String> ROLES = List.of("groups");
    private static final String HEADER = "jwt-auth";

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(
            new TestSecurityConfig.AuthcDomain("jwt", 0).jwtHttpAuthenticator(
                new JwtConfigBuilder().jwtHeader(HEADER)
                    .signingKey(List.of(Base64.getEncoder().encodeToString(KEYS.getPublic().getEncoded())))
                    .subjectKey(SUBJECT)
                    .rolesKey(ROLES)
            ).backend("noop")
        )
        .authz(new AuthzDomain("internal").httpEnabled(true).authorizationBackend(new AuthorizationBackend("internal").config(Map.of())))
        .users(new TestSecurityConfig.User("alice").backendRoles("directory").attr("department", "sales"))
        .build();

    @Test
    public void shouldCombineCurrentTokenRolesWithInternalUserOnEveryRequest() {
        var tokens = new JwtAuthorizationHeaderFactory(KEYS.getPrivate(), SUBJECT, ROLES, HEADER);
        for (String role : List.of("first", "second")) {
            try (var client = cluster.getRestClient(tokens.generateValidToken("alice", role))) {
                var response = client.getAuthInfo();
                response.assertStatusCode(200);
                assertThat(response.getTextArrayFromJsonBody("/backend_roles"), containsInAnyOrder(role, "directory"));
                assertThat(response.getTextArrayFromJsonBody("/custom_attribute_names"), hasItem("attr.internal.department"));
            }
        }
    }
}
