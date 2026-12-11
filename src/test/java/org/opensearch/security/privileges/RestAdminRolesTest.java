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

package org.opensearch.security.privileges;

import java.util.List;
import java.util.Set;

import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.security.support.ConfigConstants;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;

public class RestAdminRolesTest {

    private final RestAdminRoles restAdminRoles = new RestAdminRoles(
        Settings.builder().putList(ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED, List.of("all_access", "custom_rest_admin")).build()
    );

    private final RestAdminRoles unconfigured = new RestAdminRoles(Settings.EMPTY);

    @Test
    public void matches_trueWhenAnyMappedRoleIsConfigured() {
        assertThat(restAdminRoles.matches(Set.of("all_access")), is(true));
        assertThat(restAdminRoles.matches(Set.of("readall", "custom_rest_admin")), is(true));
    }

    @Test
    public void matches_falseForOtherRolesEmptyOrNull() {
        assertThat(restAdminRoles.matches(Set.of("readall")), is(false));
        assertThat(restAdminRoles.matches(Set.of()), is(false));
        assertThat(restAdminRoles.matches(null), is(false));
    }

    @Test
    public void matches_isExactNotWildcard() {
        RestAdminRoles wildcardEntry = new RestAdminRoles(
            Settings.builder().putList(ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED, List.of("sec_*")).build()
        );
        assertThat(wildcardEntry.matches(Set.of("sec_admin")), is(false));
        assertThat(wildcardEntry.matches(Set.of("sec_*")), is(true));
    }

    @Test
    public void matches_falseWhenNothingConfigured() {
        assertThat(unconfigured.matches(Set.of("all_access")), is(false));
    }

    @Test
    public void isEmpty_reflectsConfiguration() {
        assertThat(restAdminRoles.isEmpty(), is(false));
        assertThat(unconfigured.isEmpty(), is(true));
    }

    @Test
    public void roles_parsedFromYamlFlowSequence() throws Exception {
        // How the demo installer and the test clusters in build.gradle write the setting to opensearch.yml.
        Settings settings = Settings.builder()
            .loadFromSource("plugins.security.restapi.roles_enabled: [\"all_access\", \"custom_rest_admin\"]", XContentType.YAML)
            .build();
        assertThat(new RestAdminRoles(settings).roles(), equalTo(Set.of("all_access", "custom_rest_admin")));
    }

    @Test
    public void roles_parsedFromYamlBlockList() throws Exception {
        Settings settings = Settings.builder()
            .loadFromSource("plugins.security.restapi.roles_enabled:\n  - all_access\n  - custom_rest_admin\n", XContentType.YAML)
            .build();
        assertThat(new RestAdminRoles(settings).roles(), equalTo(Set.of("all_access", "custom_rest_admin")));
    }

    @Test
    public void roles_parsedFromIndexedKeys() {
        Settings settings = Settings.builder()
            .put(ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED + ".0", "all_access")
            .put(ConfigConstants.SECURITY_RESTAPI_ROLES_ENABLED + ".1", "custom_rest_admin")
            .build();
        assertThat(new RestAdminRoles(settings).roles(), equalTo(Set.of("all_access", "custom_rest_admin")));
    }
}
