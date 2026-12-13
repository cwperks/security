# How a read passes through DLS, FLS and field masking

Suppose Alice searches `tickets` and `announcements` for "printer". Her role lets her read all announcements and only tickets assigned to her team. It hides internal notes and masks customer emails.

| Decision | Where to look |
| --- | --- |
| May Alice search these indices? | [SecurityFilter](../src/main/java/org/opensearch/security/filter/SecurityFilter.java) and [PrivilegesEvaluator](../src/main/java/org/opensearch/security/privileges/PrivilegesEvaluator.java) |
| Which tickets may match? | [DocumentPrivileges](../src/main/java/org/opensearch/security/privileges/dlsfls/DocumentPrivileges.java) supplies document-level security (DLS) restrictions per index. |
| Which fields may Alice see? | [FieldPrivileges](../src/main/java/org/opensearch/security/privileges/dlsfls/FieldPrivileges.java) supplies field-level security (FLS) rules. |
| Which values need masking? | [FieldMasking](../src/main/java/org/opensearch/security/privileges/dlsfls/FieldMasking.java) supplies masking rules. |

## Follow the search

After authorizing the action, `SecurityFilter` invokes [DlsFlsValveImpl](../src/main/java/org/opensearch/security/configuration/DlsFlsValveImpl.java). A return value of `true` lets the original action continue. A return value of `false` means the caller must stop. The valve may have rejected the request or taken responsibility for completing it asynchronously.

Two independent decisions are easy to confuse. `LEGACY` and `V4` select how Security evaluates privileges. The DLS mode determines where the document restriction takes effect.

| DLS mode | How it works |
| --- | --- |
| Lucene-level | Apply the restriction when reading the shard. |
| Filter-level | Add a restriction to the search query before dispatch. |
| Adaptive | Normally use reader enforcement. A role restriction containing a terms lookup query (TLQ) selects filter-level enforcement. The valve also honors an inherited filter-level decision. |

### Filter-level DLS

[DlsFilterBuilder](../src/main/java/org/opensearch/security/configuration/DlsFilterBuilder.java) takes the restrictions and target indices. For Alice's search, the resulting logic is equivalent to

```text
matches("printer") AND (
    (_index = tickets AND team = Alice's team)
    OR _index = announcements
)
```

The builder constructs the parenthesized part. At least one alternative must match. The unrestricted branch keeps announcements visible. With only unrestricted targets the builder returns `null`, so the original request can continue. For a single index the handler can omit the index condition. The handler decides this from the original target selection, since the local subset alone can be misleading.

[DlsFilterLevelActionHandler](../src/main/java/org/opensearch/security/configuration/DlsFilterLevelActionHandler.java) combines the filter with the caller's query and dispatches a search. For GET and multi-GET it constructs an ID-constrained search and converts the hits back to the requested response type.

### When the role itself needs data

Suppose the role obtains Alice's teams from a membership document. Reading membership data to evaluate the role and allowing Alice to read that document directly are separate authorization decisions.

1. The builder finds terms lookups in the rendered role queries. It returns the query and a [DocumentAllowList](../src/main/java/org/opensearch/security/privileges/DocumentAllowList.java) together. ID lookups identify a specific document. Query-based lookups have no fixed ID and use `ANY_DOCUMENT_ID` for the lookup index.
2. The handler applies the list to the search context. Core can then resolve the role's lookup while rewriting the search.
3. Closing the stored context restores the dispatching thread's previous headers. Child work can still have a captured copy. The allowlist describes documents and does not identify which clause initiated a read.

When reviewing changes, trace the context received by each child operation. A caller-supplied lookup should use the caller's permissions. Dashboards multi-tenancy also uses the allowlist and has its own lifecycle.

### Shard readers and hybrid queries

[SecurityFlsDlsIndexSearcherWrapper](../src/main/java/org/opensearch/security/configuration/SecurityFlsDlsIndexSearcherWrapper.java) selects the rules for each shard. [DlsFlsFilterLeafReader](../src/main/java/org/opensearch/security/configuration/DlsFlsFilterLeafReader.java) applies reader restrictions. Completing DLS at filter level still leaves FLS and masking to evaluate.

For supported hybrid searches, the handler can place the filter inside the hybrid query so it stays top-level. Check `QueryHandling` before concluding that reader DLS can be skipped.

| Marker | Meaning |
| --- | --- |
| `OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE` | Filter-level DLS has taken responsibility for document restriction. |
| `OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED` | The hybrid query already contains the filter. Reader DLS still applies. |

## Where to start debugging

- Unexpected query shape or index qualification → `DlsFilterBuilderTest`.
- Dispatch, completion markers or hybrid query handling → `DlsFilterLevelActionHandlerTest` and `DlsFlsValveImplTest`.
- Lookup access and field visibility across requests → `TermsLookupQueryAccessTests` and `TermsLookupFieldRestrictionsTest`.
