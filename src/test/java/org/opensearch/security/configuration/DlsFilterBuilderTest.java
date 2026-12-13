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

package org.opensearch.security.configuration;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import org.opensearch.index.query.QueryBuilder;
import org.opensearch.indices.TermsLookup;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.privileges.dlsfls.DocumentPrivileges.RenderedDlsQuery;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.opensearch.index.query.QueryBuilders.boolQuery;
import static org.opensearch.index.query.QueryBuilders.termQuery;
import static org.opensearch.index.query.QueryBuilders.termsLookupQuery;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class DlsFilterBuilderTest {
    @Test
    public void unrestrictedTargetsNeedNoFilter() {
        var restrictions = Map.of("public", DlsRestriction.NONE, "other", DlsRestriction.FULL);
        assertThat(DlsFilterBuilder.build(restrictions, Set.of("public", "missing"), true, null), nullValue());
    }

    @Test
    public void singleIndexAcceptsEitherRoleQuery() {
        var first = termQuery("team", "red");
        var second = termQuery("team", "blue");
        var restriction = new DlsRestriction(List.of(rule(first), rule(second)));
        var filter = DlsFilterBuilder.build(Map.of("docs", restriction), Set.of("docs"), false, null);
        assertThat(filter.query(), is(boolQuery().minimumShouldMatch(1).should(first).should(second)));
        assertThat(filter.lookupDocuments().isEmpty(), is(true));
    }

    @Test
    public void mixedTargetsScopeEachClauseToItsQualifiedIndex() {
        var query = termQuery("team", "red");
        var restriction = new DlsRestriction(List.of(rule(query)));
        var filter = DlsFilterBuilder.build(Map.of("docs", restriction), Set.of("docs", "public"), true, "east");
        assertThat(filter.query().minimumShouldMatch(), is("1"));
        assertThat(
            filter.query().should(),
            containsInAnyOrder(boolQuery().must(termQuery("_index", "east:docs")).must(query), termQuery("_index", "east:public"))
        );
    }

    @Test
    public void collectsNestedLookupsOnlyForTargetIndices() {
        var byId = termsLookupQuery("team", new TermsLookup("users", "alice", "teams"));
        var byQuery = termsLookupQuery("team", new TermsLookup("groups", null, "teams", termQuery("active", true)));
        var restriction = new DlsRestriction(List.of(rule(boolQuery().should(byId).should(byQuery))));
        var restrictions = Map.of("docs", restriction, "other", DlsRestriction.FULL);
        var documents = DlsFilterBuilder.build(restrictions, Set.of("docs"), false, null).lookupDocuments();
        assertThat(documents.isAllowed("users", "alice"), is(true));
        assertThat(documents.isAllowed("users", "bob"), is(false));
        assertThat(documents.isAllowed("groups", DocumentAllowList.ANY_DOCUMENT_ID), is(true));
        assertThat(DlsFilterBuilder.build(restrictions, Set.of("other"), false, null).lookupDocuments().isEmpty(), is(true));
    }

    private static RenderedDlsQuery rule(QueryBuilder query) {
        RenderedDlsQuery rule = mock(RenderedDlsQuery.class);
        when(rule.getQueryBuilder()).thenReturn(query);
        return rule;
    }
}
