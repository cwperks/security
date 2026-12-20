/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.rest;

import java.util.List;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.rest.RestHandler.Route;
import org.opensearch.rest.RestParameter;
import org.opensearch.threadpool.ThreadPool;

import static org.junit.Assert.assertEquals;
import static org.mockito.Mockito.mock;

public class SecurityInfoActionTest {
    @Test
    public void prefixedRoutesRetainAuthInfoParameters() {
        var action = new SecurityInfoAction(Settings.EMPTY, null, null, mock(ThreadPool.class));
        assertAuthInfoParameters(action.routes());
        assertAuthInfoParameters(action.deprecatedRoutes());
    }

    private static void assertAuthInfoParameters(List<? extends Route> routes) {
        assertEquals(2, routes.size());
        for (Route route : routes) {
            var keys = route.parameters().stream().map(RestParameter::getKey).toList();
            assertEquals(route.getPath(), List.of("verbose", "auth_type"), keys);
        }
    }
}
