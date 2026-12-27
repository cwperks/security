/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import java.util.Map;
import java.util.Set;

import com.google.common.collect.ImmutableMap;
import com.google.common.collect.ImmutableSet;

import org.opensearch.security.user.User;

/** Only the authorizer's contribution, including roles also present on the current request. */
public record AuthorizationResult(Set<String> backendRoles, Set<String> securityRoles, Map<String, String> attributes) {

    public static final AuthorizationResult EMPTY = new AuthorizationResult(Set.of(), Set.of(), Map.of());

    public AuthorizationResult {
        backendRoles = ImmutableSet.copyOf(backendRoles);
        securityRoles = ImmutableSet.copyOf(securityRoles);
        attributes = ImmutableMap.copyOf(attributes);
    }

    public static AuthorizationResult backendRoles(Set<String> roles) {
        return new AuthorizationResult(roles, Set.of(), Map.of());
    }

    public User applyTo(User user) {
        return user.withRoles(backendRoles).withSecurityRoles(securityRoles).withAttributes(attributes);
    }
}
