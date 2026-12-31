/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.support;

import org.apache.lucene.tests.util.LuceneTestCase;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;

public class HeaderHelperTests extends LuceneTestCase {

    public void testLocalClusterNodeRequest() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);

        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_INTERCLUSTER_REQUEST, Boolean.TRUE);

        assertTrue(HeaderHelper.isLocalClusterNodeRequest(context));
        assertFalse(HeaderHelper.isRemoteClusterNodeRequest(context));
    }

    public void testDualModePreservesHeaderHandlingWithoutNodeIdentity() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);
        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_CHANNEL_TYPE, "transport");
        context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER, "true");
        assertNull(HeaderHelper.getSafeFromHeader(context, ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER));

        context.putTransient(ConfigConstants.SECURITY_SSL_DUAL_MODE_SKIP_SECURITY, Boolean.TRUE);
        assertTrue(HeaderHelper.isDualModeRequest(context));
        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));
        assertFalse(HeaderHelper.isRemoteClusterNodeRequest(context));
        assertEquals("true", HeaderHelper.getSafeFromHeader(context, ConfigConstants.OPENDISTRO_SECURITY_CONF_REQUEST_HEADER));
    }

    public void testRemoteClusterNodeRequest() {
        final ThreadContext context = new ThreadContext(Settings.EMPTY);

        assertFalse(HeaderHelper.isRemoteClusterNodeRequest(context));

        context.putTransient(ConfigConstants.OPENDISTRO_SECURITY_SSL_TRANSPORT_TRUSTED_CLUSTER_REQUEST, Boolean.TRUE);

        assertTrue(HeaderHelper.isRemoteClusterNodeRequest(context));
        assertFalse(HeaderHelper.isLocalClusterNodeRequest(context));
    }
}
