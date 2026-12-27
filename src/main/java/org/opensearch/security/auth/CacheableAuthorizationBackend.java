/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import org.opensearch.security.user.User;

/**
 * Opt in only if the result for an HTTP-authenticated user can be reused by username within
 * the same authentication domain. Never include claims supplied by the request in the result.
 * The role cache is bypassed when an authentication backend supplies additional context
 * (such as an LDAP entry) or maps the login to a different username.
 */
public interface CacheableAuthorizationBackend extends AuthorizationBackend {
    AuthorizationResult authorize(String username, AuthenticationContext context);

    @Override
    default User addRoles(User user, AuthenticationContext context) {
        return user == null ? null : authorize(user.getName(), context).applyTo(user);
    }
}
