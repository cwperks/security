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

package org.opensearch.security.cache;

import java.nio.file.Path;
import java.util.Set;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.auth.AuthenticationContext;
import org.opensearch.security.auth.AuthorizationResult;
import org.opensearch.security.auth.CacheableAuthorizationBackend;

public class DummyAuthorizer implements CacheableAuthorizationBackend {

    private static volatile long count;

    public DummyAuthorizer(final Settings settings, final Path configPath) {}

    @Override
    public String getType() {
        return "dummy";
    }

    @Override
    public AuthorizationResult authorize(String username, AuthenticationContext context) throws OpenSearchSecurityException {
        count++;
        return AuthorizationResult.backendRoles(Set.of("role_" + username + "_" + System.currentTimeMillis() + "_" + count));
    }

    public static long getCount() {
        return count;
    }

    public static void reset() {
        count = 0;
    }

}
