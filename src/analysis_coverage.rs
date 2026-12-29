//! Consistent, concise analysis coverage classification shared by MCP and GUI.
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoverageStatus {
    #[default]
    Complete,
    Partial,
    BudgetLimited,
    Unsupported,
    Cancelled,
    Failed,
}

impl CoverageStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::BudgetLimited => "budget_limited",
            Self::Unsupported => "unsupported",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "complete" => Some(Self::Complete),
            "partial" => Some(Self::Partial),
            "budget_limited" => Some(Self::BudgetLimited),
            "unsupported" => Some(Self::Unsupported),
            "cancelled" => Some(Self::Cancelled),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }

    pub fn gui_label(self) -> &'static str {
        match self {
            Self::Complete => "Complete",
            Self::Partial => "Partial coverage",
            Self::BudgetLimited => "Budget-limited",
            Self::Unsupported => "Unsupported",
            Self::Cancelled => "Cancelled",
            Self::Failed => "Failed",
        }
    }

    pub fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }

    fn severity_rank(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::Partial => 1,
            Self::BudgetLimited => 2,
            Self::Unsupported => 3,
            Self::Failed => 4,
            Self::Cancelled => 5,
        }
    }

    pub fn empty_result_message(self, scope: &str) -> String {
        match self {
            Self::Complete => format!("No matches found in {scope} (complete coverage)."),
            Self::Partial => format!(
                "No matches found in the scanned portion of {scope} — coverage is partial; absence is not established."
            ),
            Self::BudgetLimited => format!(
                "No matches found before hitting the analysis budget in {scope} — coverage is budget-limited; absence is not established."
            ),
            Self::Unsupported => format!(
                "No results — the requested operation or target is unsupported in {scope}; absence is not established."
            ),
            Self::Cancelled => format!(
                "No matches found before cancellation in {scope} — scan was cancelled; absence is not established."
            ),
            Self::Failed => {
                format!("No results — analysis failed in {scope}; absence is not established.")
            }
        }
    }
}

/// Build a compact `analysis_coverage` JSON summary.
///
/// `complete_negative_valid` is true only when the full requested scope was
/// examined from the beginning with no remaining continuation, prior matches,
/// budget cap, unsupported target, cancellation, or failure.
pub fn summary_json(
    status: CoverageStatus,
    has_more: bool,
    reason: Option<&str>,
    empty: bool,
) -> Value {
    summary_json_scoped(status, has_more, reason, empty, None, None, false)
}

fn summary_json_scoped(
    status: CoverageStatus,
    has_more: bool,
    reason: Option<&str>,
    empty: bool,
    page_complete: Option<bool>,
    cumulative_scan_complete: Option<bool>,
    has_prior_or_cumulative_matches: bool,
) -> Value {
    let effective = if status.is_complete() && has_more {
        CoverageStatus::Partial
    } else {
        status
    };
    let complete = effective.is_complete() && !has_more;
    let complete_negative_valid = complete && empty && !has_prior_or_cumulative_matches;
    let mut obj = json!({
        "status": effective.as_str(),
        "complete": complete,
        "complete_negative_valid": complete_negative_valid,
    });
    if let Some(page_ok) = page_complete
        && !complete
    {
        obj["page_complete"] = json!(page_ok);
    }
    if let Some(cum_ok) = cumulative_scan_complete {
        obj["cumulative_scan_complete"] = json!(cum_ok);
    }
    if !complete {
        let base = reason.unwrap_or(match effective {
            CoverageStatus::Complete => "partial coverage or remaining pages",
            CoverageStatus::Partial => "more pages remain or part of the scope was not covered",
            CoverageStatus::BudgetLimited => "analysis stopped at a configured budget limit",
            CoverageStatus::Unsupported => "target or operation is unsupported in loaded DEX",
            CoverageStatus::Cancelled => "operation was cancelled before completion",
            CoverageStatus::Failed => "operation failed before completion",
        });
        let text = if empty && !base.contains("absence") && !base.contains("zero") {
            format!("{base}; zero results do not establish absence")
        } else {
            base.to_owned()
        };
        obj["reason"] = json!(text);
    }
    obj
}

fn is_empty_result(data: &Value) -> bool {
    if let Some(results) = data.get("results").and_then(Value::as_array) {
        return results.is_empty()
            || results.iter().all(|entry| {
                entry.get("error").is_some() || entry.get("data").is_some_and(is_empty_result)
            });
    }
    for key in ["items", "call_sites", "edges", "matches"] {
        if let Some(arr) = data.get(key).and_then(Value::as_array) {
            return arr.is_empty();
        }
    }
    if let Some(nodes) = data.get("nodes").and_then(Value::as_array) {
        return nodes.len() <= 1
            && data
                .get("edges")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty);
    }
    if let Some(committed) = data.get("committed_items").and_then(Value::as_u64) {
        return committed == 0;
    }
    if let Some(items) = data
        .get("result")
        .and_then(|r| r.get("items"))
        .and_then(Value::as_array)
    {
        return items.is_empty();
    }
    false
}

fn has_more_pages(data: &Value) -> bool {
    data.get("next_offset").is_some_and(|v| !v.is_null())
        || data.get("next_cursor").is_some_and(|v| !v.is_null())
        || data.get("next_method_offset").is_some_and(|v| !v.is_null())
        || data.get("next_line").is_some_and(|v| !v.is_null())
        || data
            .get("next_query_arguments")
            .is_some_and(Value::is_object)
        || data["has_more"] == true
        || data["exhausted"] == false
}

fn started_after_beginning(data: &Value) -> bool {
    data["started_from_beginning"] == false
        || data["resumed_from_cursor"] == true
        || data["coverage"]["prior_coverage_unknown"] == true
        || data["offset"].as_u64().unwrap_or(0) > 0
        || data["source_offset"].as_u64().unwrap_or(0) > 0
        || data["method_offset"].as_u64().unwrap_or(0) > 0
        || data["line_offset"].as_u64().unwrap_or(1) > 1
        || data["line_start"].as_u64().unwrap_or(1) > 1
        || data["coverage"]["first_line"].as_u64().unwrap_or(1) > 1
        || data["query_page"]["offset"].as_u64().unwrap_or(0) > 0
}

fn has_nonzero_cumulative_total(data: &Value) -> bool {
    data["total"].as_u64().unwrap_or(0) > 0
        || data["matching_total"].as_u64().unwrap_or(0) > 0
        || data["matches_so_far"].as_u64().unwrap_or(0) > 0
        || data["committed_items"].as_u64().unwrap_or(0) > 0
}

fn classify_call_graph_entry(data: &Value) -> (CoverageStatus, bool, Option<&'static str>) {
    let has_more = has_more_pages(data);
    let partial_slice = started_after_beginning(data);
    let direction = data["direction"].as_str().unwrap_or("");
    let body_kind = data["root_body_kind"]
        .as_str()
        .or_else(|| data["root_body"].as_str())
        .unwrap_or("code");
    let outgoing_missing_body =
        matches!(direction, "callees" | "both") && !matches!(body_kind, "" | "code");

    if data["root_resolution_complete"] == false {
        (
            CoverageStatus::Unsupported,
            has_more,
            Some("root declaration is unresolved in loaded DEX"),
        )
    } else if direction == "callees" && outgoing_missing_body && body_kind != "undecodable" {
        let reason = match body_kind {
            "not_loaded" => {
                "root method body is not loaded in project DEX; outgoing callees cannot be examined"
            }
            "abstract" => {
                "root method is abstract and has no DEX code body; outgoing callees cannot be examined"
            }
            "native" => {
                "root method is native and has no DEX code body; outgoing callees cannot be examined"
            }
            _ => "root method has no DEX code body; outgoing callees cannot be examined",
        };
        (CoverageStatus::Unsupported, has_more, Some(reason))
    } else if data["response_budget_limited"] == true
        || data["truncated"] == true
        || data["semantic_edges"]["budget_skips"].as_u64().unwrap_or(0) > 0
    {
        (
            CoverageStatus::BudgetLimited,
            has_more,
            Some("call graph reached node, edge, semantic, or output budget"),
        )
    } else if outgoing_missing_body {
        let reason = match (direction, body_kind) {
            ("callees", "undecodable") => {
                "root method body could not be decoded; outgoing callees could not be examined"
            }
            ("both", "not_loaded") => {
                "incoming callers were scanned, but root method body is not loaded in project DEX; outgoing callees cannot be examined"
            }
            ("both", "abstract") => {
                "incoming callers were scanned, but root method is abstract; outgoing callees cannot be examined"
            }
            ("both", "native") => {
                "incoming callers were scanned, but root method is native; outgoing callees cannot be examined"
            }
            ("both", "undecodable") => {
                "incoming callers were scanned, but root method body could not be decoded; outgoing callees cannot be examined"
            }
            _ => {
                "incoming callers were scanned, but root method has no DEX code body; outgoing callees cannot be examined"
            }
        };
        (CoverageStatus::Partial, has_more, Some(reason))
    } else if data["scan_complete"] == false
        || data["depth_boundary_reached"] == true
        || data["semantic_edges"]["complete"] == false
        || has_more
    {
        (
            CoverageStatus::Partial,
            has_more,
            Some("call graph has undecodable methods, depth boundary, or remaining pages"),
        )
    } else if partial_slice {
        (
            CoverageStatus::Partial,
            false,
            Some(
                "call graph page started after offset 0; prior items are not included on this page",
            ),
        )
    } else {
        (CoverageStatus::Complete, false, None)
    }
}

/// Classify a plugin analysis page (used by both MCP `run_plugin_analysis` /
/// `get_plugin_analysis` and GUI `ResultsWindow`).
pub fn classify_plugin_page(page: &Value) -> (CoverageStatus, bool, Option<String>) {
    let status_str = page["status"].as_str().unwrap_or("");
    let has_more = has_more_pages(page);
    let partial_slice = started_after_beginning(page);
    match status_str {
        "cancelled" | "canceled" => {
            return (
                CoverageStatus::Cancelled,
                false,
                Some("plugin analysis cancelled".into()),
            );
        }
        "failed" | "error" => {
            let err = page["error"]
                .as_str()
                .map(|s| s.chars().take(160).collect::<String>())
                .unwrap_or_else(|| "plugin analysis failed".into());
            return (CoverageStatus::Failed, false, Some(err));
        }
        "running" | "queued" | "pending" => {
            return (
                CoverageStatus::Partial,
                true,
                Some("plugin analysis still running".into()),
            );
        }
        "unsupported" => {
            return (
                CoverageStatus::Unsupported,
                false,
                Some("unsupported plugin target or operation".into()),
            );
        }
        "budget_limited" | "limited" => {
            return (
                CoverageStatus::BudgetLimited,
                has_more,
                Some("plugin analysis reached a configured budget limit".into()),
            );
        }
        "complete" => {}
        _ => {
            if page["error"].is_string() {
                let err = page["error"]
                    .as_str()
                    .unwrap_or("plugin analysis failed")
                    .chars()
                    .take(160)
                    .collect::<String>();
                return (CoverageStatus::Failed, false, Some(err));
            }
            return (
                CoverageStatus::Partial,
                true,
                Some("plugin analysis status is not complete".into()),
            );
        }
    }
    if let Some(err) = page["error"].as_str() {
        return (
            CoverageStatus::Failed,
            false,
            Some(err.chars().take(160).collect()),
        );
    }

    let Some(result) = page.get("result").filter(|v| v.is_object()) else {
        return (
            CoverageStatus::Partial,
            has_more,
            Some("plugin result payload is missing".into()),
        );
    };
    let Some(coverage) = result.get("coverage").filter(|v| v.is_object()) else {
        return (
            CoverageStatus::Partial,
            has_more,
            Some("plugin did not report structured coverage metadata".into()),
        );
    };

    let cov_status = coverage["status"].as_str().unwrap_or("");
    if matches!(cov_status, "failed" | "error")
        || coverage["failed"] == true
        || coverage["error"].is_string()
    {
        let err = coverage["error"]
            .as_str()
            .map(|s| s.chars().take(160).collect::<String>())
            .unwrap_or_else(|| "plugin coverage reported failure".into());
        return (CoverageStatus::Failed, false, Some(err));
    }
    if matches!(cov_status, "cancelled" | "canceled") || coverage["cancelled"] == true {
        return (
            CoverageStatus::Cancelled,
            false,
            Some("plugin coverage reported cancellation".into()),
        );
    }
    if cov_status == "unsupported" || coverage["unsupported"] == true {
        return (
            CoverageStatus::Unsupported,
            false,
            Some("unsupported plugin target or operation".into()),
        );
    }
    if matches!(
        cov_status,
        "budget_limited" | "limited" | "storage_limit" | "site_budget"
    ) || coverage["budget_exhausted"] == true
        || coverage["budget_limited"] == true
        || coverage["truncated"] == true
        || coverage["queries"].as_array().is_some_and(|qs| {
            qs.iter()
                .any(|q| matches!(q["status"].as_str(), Some("site_budget" | "budget_limited")))
        })
    {
        return (
            CoverageStatus::BudgetLimited,
            has_more,
            Some("plugin query or site budget reached".into()),
        );
    }
    if matches!(cov_status, "running" | "in_progress") {
        return (
            CoverageStatus::Partial,
            true,
            Some("plugin coverage indicates scan is still in progress".into()),
        );
    }

    let has_diagnostics = coverage["diagnostics"]
        .as_array()
        .is_some_and(|d| !d.is_empty())
        || coverage["errors"].as_array().is_some_and(|e| !e.is_empty())
        || coverage["registry_errors"]
            .as_array()
            .is_some_and(|e| !e.is_empty());
    let explicit_incomplete = matches!(cov_status, "partial" | "incomplete")
        || coverage["complete"] == false
        || coverage["sink_scan_complete"] == false
        || coverage["coverage_complete"] == false
        || coverage["scan_complete"] == false
        || coverage["diagnostics_truncated"] == true
        || coverage["errors_truncated"] == true
        || has_diagnostics;
    if explicit_incomplete {
        return (
            CoverageStatus::Partial,
            has_more,
            Some("plugin scan hit analysis limits or recorded diagnostics".into()),
        );
    }
    if has_more {
        return (
            CoverageStatus::Partial,
            true,
            Some("more plugin result pages remain".into()),
        );
    }
    if partial_slice {
        return (
            CoverageStatus::Partial,
            false,
            Some("plugin result page started after offset 0; prior items are omitted".into()),
        );
    }

    let explicit_complete = coverage["complete"] == true
        || coverage["scan_complete"] == true
        || coverage["sink_scan_complete"] == true
        || coverage["coverage_complete"] == true
        || matches!(
            cov_status,
            "complete"
                | "complete_supported_sinks"
                | "complete_supported_fetches"
                | "scanned_supported_sinks"
        );
    if !explicit_complete {
        return (
            CoverageStatus::Partial,
            false,
            Some("plugin coverage did not explicitly confirm completion".into()),
        );
    }

    (CoverageStatus::Complete, false, None)
}

/// Classify an MCP analysis tool result into a compact `analysis_coverage` object.
/// Operates purely by immutable reference with zero cloning of `data`.
pub fn classify_mcp_result(tool: &str, data: &Value) -> Value {
    let empty = is_empty_result(data);
    let has_more = has_more_pages(data);
    let partial_slice = started_after_beginning(data);

    match tool {
        "run_plugin_analysis" | "get_plugin_analysis" => {
            let (status, more, reason) = classify_plugin_page(data);
            let page_ok = matches!(status, CoverageStatus::Complete)
                || (matches!(status, CoverageStatus::Partial)
                    && (partial_slice || more)
                    && data["status"] == "complete");
            return summary_json_scoped(
                status,
                more,
                reason.as_deref(),
                empty,
                (partial_slice || more).then_some(page_ok),
                None,
                has_nonzero_cumulative_total(data),
            );
        }
        "start_source_search" | "get_source_search_status" | "get_source_search_results" => {
            let status_str = data["status"].as_str().unwrap_or("");
            let job_partial_origin = data["started_from_beginning"] == false
                || data["coverage"]["prior_coverage_unknown"] == true;
            let results_nonzero_offset =
                tool == "get_source_search_results" && data["offset"].as_u64().unwrap_or(0) > 0;
            let (status, reason): (CoverageStatus, Option<&str>) = match status_str {
                "cancelled" => (
                    CoverageStatus::Cancelled,
                    Some("source search job cancelled"),
                ),
                "failed" => (CoverageStatus::Failed, Some("source search job failed")),
                "storage_limit" => (
                    CoverageStatus::BudgetLimited,
                    Some("source search reached disk storage budget"),
                ),
                "running" => (CoverageStatus::Partial, Some("source search still running")),
                _ if data["response_budget_limited"] == true => (
                    CoverageStatus::BudgetLimited,
                    Some("response clipped at max_output_bytes"),
                ),
                _ if data["coverage_complete"] == false
                    || data["scan_complete"] == false
                    || job_partial_origin =>
                {
                    (
                        CoverageStatus::Partial,
                        Some(
                            "source search has incomplete coverage, diagnostics, or mid-stream start",
                        ),
                    )
                }
                _ if has_more => (CoverageStatus::Partial, Some("more result pages remain")),
                _ if results_nonzero_offset => (
                    CoverageStatus::Partial,
                    Some("result page started after offset 0; prior items are omitted"),
                ),
                _ => (CoverageStatus::Complete, None),
            };
            let cumulative_done = status_str == "complete"
                && data["coverage_complete"] == true
                && data["scan_complete"] == true
                && !job_partial_origin;
            let page_ok = status_str != "cancelled"
                && status_str != "failed"
                && status_str != "running"
                && status_str != "storage_limit"
                && data["response_budget_limited"] != true;
            return summary_json_scoped(
                status,
                has_more,
                reason,
                empty,
                (results_nonzero_offset || has_more).then_some(page_ok),
                Some(cumulative_done),
                has_nonzero_cumulative_total(data),
            );
        }
        "get_call_graph" => {
            let (status, more, reason) = classify_call_graph_entry(data);
            let outgoing_missing_body =
                matches!(data["direction"].as_str(), Some("callees" | "both"))
                    && !matches!(
                        data["root_body_kind"]
                            .as_str()
                            .or_else(|| data["root_body"].as_str())
                            .unwrap_or("code"),
                        "" | "code"
                    );
            let page_ok = (partial_slice || more)
                && data["scan_complete"] != false
                && data["root_resolution_complete"] != false
                && data["response_budget_limited"] != true
                && data["truncated"] != true
                && !outgoing_missing_body;
            return summary_json_scoped(
                status,
                more,
                reason,
                empty,
                (partial_slice || more).then_some(page_ok),
                None,
                has_nonzero_cumulative_total(data),
            );
        }
        "get_call_graph_batch" => {
            let mut worst = CoverageStatus::Complete;
            let mut reason: Option<&str> = None;
            let mut any_more = has_more || data["complete"] == false;
            let mut escalate = |next: CoverageStatus, why: &'static str| {
                if next.severity_rank() > worst.severity_rank() {
                    worst = next;
                    reason = Some(why);
                } else if next == worst && reason.is_none() {
                    reason = Some(why);
                }
            };

            if data["response_budget_limited"] == true || data["truncated"] == true {
                escalate(
                    CoverageStatus::BudgetLimited,
                    "batch call graph clipped at response budget",
                );
            }
            if data["complete"] == false || has_more {
                escalate(CoverageStatus::Partial, "more batch roots or pages remain");
            }
            if partial_slice {
                escalate(
                    CoverageStatus::Partial,
                    "batch started after method_offset 0; earlier roots are omitted",
                );
            }
            if let Some(summaries) = data["root_summaries"].as_array() {
                for summary in summaries {
                    match summary["status"].as_str() {
                        Some("pending") => {
                            any_more = true;
                            escalate(
                                CoverageStatus::BudgetLimited,
                                "batch stopped before processing all requested roots",
                            );
                        }
                        Some("before_method_offset") => {
                            escalate(
                                CoverageStatus::Partial,
                                "earlier batch roots precede method_offset",
                            );
                        }
                        _ => {}
                    }
                }
            }

            let failed_queries = data["failed_queries"].as_u64().unwrap_or(0);
            let mut processed_count = 0usize;
            let mut error_count = 0usize;
            if let Some(results) = data["results"].as_array() {
                processed_count = results.len();
                for entry in results {
                    if entry.get("error").is_some() {
                        error_count += 1;
                        continue;
                    }
                    let child = entry.get("data").unwrap_or(entry);
                    let (child_status, child_more, child_reason) = classify_call_graph_entry(child);
                    if child_more {
                        any_more = true;
                    }
                    if !child_status.is_complete() {
                        escalate(
                            child_status,
                            child_reason
                                .unwrap_or("one or more batch roots have incomplete coverage"),
                        );
                    }
                }
            }
            if failed_queries > 0 || error_count > 0 {
                if processed_count > 0
                    && error_count == processed_count
                    && !any_more
                    && !partial_slice
                {
                    escalate(CoverageStatus::Failed, "all batch queries failed");
                } else {
                    escalate(CoverageStatus::Partial, "one or more batch queries failed");
                }
            }
            return summary_json(worst, any_more, reason, empty);
        }
        "search_method_source" | "search_class_source" => {
            let boundary = data["page_boundary"].as_str().unwrap_or("");
            let budget_hit = matches!(
                boundary,
                "hit_limit"
                    | "scan_budget"
                    | "time_budget"
                    | "output_budget"
                    | "byte_budget"
                    | "line_budget"
                    | "match_limit"
            );
            let omitted = data["source_coverage"]["counts"]["omitted"]
                .as_u64()
                .unwrap_or(0)
                > 0;
            let skipped_lines = data["coverage"]["skipped_oversized_lines"]
                .as_u64()
                .unwrap_or(0)
                > 0;
            let (status, reason) = if budget_hit {
                (
                    CoverageStatus::BudgetLimited,
                    Some("source search stopped at page budget; resume with next_cursor"),
                )
            } else if data["coverage_complete"] == false
                || data["scan_complete"] == false
                || omitted
                || skipped_lines
                || has_more
            {
                (
                    CoverageStatus::Partial,
                    Some("source search has skipped lines, omitted methods, or remaining pages"),
                )
            } else if partial_slice {
                (
                    CoverageStatus::Partial,
                    Some(
                        "continuation page started after line 1; earlier lines or matches are not covered by this page",
                    ),
                )
            } else {
                (CoverageStatus::Complete, None)
            };
            let page_ok = !budget_hit && !skipped_lines && !omitted;
            return summary_json_scoped(
                status,
                has_more,
                reason,
                empty,
                (partial_slice || has_more || budget_hit).then_some(page_ok),
                None,
                false,
            );
        }
        "search_code" => {
            let boundary = data["scan_boundary"].as_str().unwrap_or("");
            let budget_hit = matches!(
                boundary,
                "time_budget" | "hit_limit" | "class_limit" | "budget" | "output_budget"
            );
            let has_gaps = (data["coverage_complete"] == false && !has_more)
                || data["page_error_count"].as_u64().unwrap_or(0) > 0
                || data["truncated_resources"].as_u64().unwrap_or(0) > 0
                || data["errors_truncated"] == true
                || data["page_status"]["complete"] == false;
            let is_identifier_scan =
                data["mode"] == "identifiers" && data["execution_mode"] == "scan";
            let cumulative_done = if is_identifier_scan {
                Some(
                    !has_more
                        && !has_gaps
                        && data["coverage_complete"] == true
                        && data["exhausted"] == true
                        && data["offset"].as_u64().unwrap_or(0) == 0,
                )
            } else {
                None
            };
            let (status, reason) = if budget_hit {
                (
                    CoverageStatus::BudgetLimited,
                    Some("search page reached time or result budget; resume with next_cursor"),
                )
            } else if has_gaps || has_more {
                (
                    CoverageStatus::Partial,
                    Some("search has remaining pages or coverage diagnostics"),
                )
            } else if partial_slice {
                (
                    CoverageStatus::Partial,
                    Some(
                        "search page started after the beginning (offset/cursor); prior matches or diagnostics are not covered by this page",
                    ),
                )
            } else if empty && has_nonzero_cumulative_total(data) {
                (
                    CoverageStatus::Partial,
                    Some(
                        "earlier pages matched this query; this empty continuation page does not establish absence",
                    ),
                )
            } else {
                (CoverageStatus::Complete, None)
            };
            let page_ok = !budget_hit && !has_gaps;
            return summary_json_scoped(
                status,
                has_more,
                reason,
                empty,
                (partial_slice
                    || has_more
                    || budget_hit
                    || (empty && has_nonzero_cumulative_total(data)))
                .then_some(page_ok),
                cumulative_done,
                has_nonzero_cumulative_total(data),
            );
        }
        "get_class_source" | "get_method_source" => {
            let omitted = data["source_coverage"]["counts"]["omitted"]
                .as_u64()
                .unwrap_or(0)
                > 0;
            let (status, reason) = if omitted {
                (
                    CoverageStatus::Partial,
                    Some("some methods were omitted from reconstructed source"),
                )
            } else if has_more || data["truncated"] == true || partial_slice {
                (
                    CoverageStatus::Partial,
                    Some("response covers a partial slice of the source document"),
                )
            } else {
                (CoverageStatus::Complete, None)
            };
            return summary_json_scoped(
                status,
                has_more,
                reason,
                empty,
                (partial_slice || has_more).then_some(!omitted && data["truncated"] != true),
                None,
                false,
            );
        }
        _ => {}
    }

    let (status, reason) = if data["status"] == "cancelled" {
        (CoverageStatus::Cancelled, Some("analysis cancelled"))
    } else if data["status"] == "failed" {
        (CoverageStatus::Failed, Some("analysis failed"))
    } else if data["unsupported"] == true || data["status"] == "unsupported" {
        (
            CoverageStatus::Unsupported,
            Some("requested target or operation is unsupported"),
        )
    } else if data["response_budget_limited"] == true
        || data["budget_exhausted"] == true
        || data["truncated"] == true
        || data["errors_truncated"] == true
    {
        (
            CoverageStatus::BudgetLimited,
            Some("results clipped at a configured budget limit"),
        )
    } else if data["coverage_complete"] == false
        || data["scan_complete"] == false
        || data["complete"] == false
        || has_more
    {
        (
            CoverageStatus::Partial,
            Some("partial coverage or additional pages remain"),
        )
    } else if partial_slice {
        (
            CoverageStatus::Partial,
            Some("page started after offset 0; prior items are omitted from this page"),
        )
    } else {
        (CoverageStatus::Complete, None)
    };
    let page_ok = data["coverage_complete"] != false
        && data["scan_complete"] != false
        && data["complete"] != false
        && data["response_budget_limited"] != true
        && data["budget_exhausted"] != true
        && data["truncated"] != true
        && data["errors_truncated"] != true;
    summary_json_scoped(
        status,
        has_more,
        reason,
        empty,
        (partial_slice || has_more).then_some(page_ok),
        None,
        has_nonzero_cumulative_total(data),
    )
}

pub fn should_attach(tool: &str) -> bool {
    !matches!(
        tool,
        "list_instances"
            | "resolve_instance"
            | "get_instance_info"
            | "get_health"
            | "open_apk"
            | "close_project"
            | "forget_instance"
            | "cancel_source_search"
            | "release_source_search"
            | "cancel_export"
            | "cancel_plugin_analysis"
            | "list_analysis_plugins"
    )
}

/// Attach `analysis_coverage` in place without cloning `data`.
pub fn attach_mcp_coverage(tool: &str, data: &mut Value) {
    if !should_attach(tool) || !data.is_object() {
        return;
    }
    let summary = classify_mcp_result(tool, data);
    if let Some(obj) = data.as_object_mut() {
        obj.insert("analysis_coverage".into(), summary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_zero_result_never_reports_complete_negative() {
        for (status, expected_status) in [
            (CoverageStatus::Partial, "partial"),
            (CoverageStatus::BudgetLimited, "budget_limited"),
            (CoverageStatus::Unsupported, "unsupported"),
            (CoverageStatus::Cancelled, "cancelled"),
            (CoverageStatus::Failed, "failed"),
        ] {
            let summary = summary_json(status, false, None, true);
            assert_eq!(summary["status"], expected_status);
            assert_eq!(summary["complete"], false);
            assert_eq!(summary["complete_negative_valid"], false);
            assert!(
                summary["reason"]
                    .as_str()
                    .unwrap()
                    .contains("zero results do not establish absence"),
                "{summary}"
            );
            assert!(
                summary.to_string().len() < 260,
                "coverage summary should stay compact: {summary}"
            );
        }

        let complete = summary_json(CoverageStatus::Complete, false, None, true);
        assert_eq!(complete["status"], "complete");
        assert_eq!(complete["complete"], true);
        assert_eq!(complete["complete_negative_valid"], true);
        assert!(complete.get("reason").is_none());

        let complete_with_more = summary_json(CoverageStatus::Complete, true, None, true);
        assert_eq!(complete_with_more["status"], "partial");
        assert_eq!(complete_with_more["complete"], false);
        assert_eq!(complete_with_more["complete_negative_valid"], false);
    }

    #[test]
    fn classifies_all_mcp_result_shapes_consistently() {
        let empty_complete = classify_mcp_result(
            "search_code",
            &json!({"items":[],"offset":0,"source_offset":0,"started_from_beginning":true,"exhausted":true,"scan_boundary":"exhausted","page_error_count":0,"truncated_resources":0,"errors_truncated":false,"page_status":{"complete":true}}),
        );
        assert_eq!(empty_complete["status"], "complete");
        assert_eq!(empty_complete["complete_negative_valid"], true);

        let empty_offset_suffix = classify_mcp_result(
            "search_code",
            &json!({"items":[],"offset":1,"source_offset":0,"started_from_beginning":false,"exhausted":true,"scan_boundary":"exhausted","page_error_count":0,"truncated_resources":0,"errors_truncated":false,"page_status":{"complete":true}}),
        );
        assert_eq!(empty_offset_suffix["status"], "partial");
        assert_eq!(empty_offset_suffix["complete"], false);
        assert_eq!(empty_offset_suffix["complete_negative_valid"], false);
        assert_eq!(empty_offset_suffix["page_complete"], true);

        let empty_budget = classify_mcp_result(
            "search_code",
            &json!({"items":[],"offset":0,"started_from_beginning":true,"exhausted":false,"next_cursor":"abc:10:0","scan_boundary":"time_budget","page_error_count":0,"truncated_resources":0,"errors_truncated":false,"page_status":{"complete":false}}),
        );
        assert_eq!(empty_budget["status"], "budget_limited");
        assert_eq!(empty_budget["complete_negative_valid"], false);

        let unresolved_graph = classify_mcp_result(
            "get_call_graph",
            &json!({"call_sites":[],"root_resolution_complete":false,"scan_complete":true}),
        );
        assert_eq!(unresolved_graph["status"], "unsupported");
        assert_eq!(unresolved_graph["complete_negative_valid"], false);

        let cancelled_job = classify_mcp_result(
            "get_source_search_status",
            &json!({"status":"cancelled","committed_items":0,"scan_complete":false,"coverage_complete":false}),
        );
        assert_eq!(cancelled_job["status"], "cancelled");
        assert_eq!(cancelled_job["complete_negative_valid"], false);

        let failed_plugin = classify_mcp_result(
            "get_plugin_analysis",
            &json!({"status":"failed","error":"plugin crashed"}),
        );
        assert_eq!(failed_plugin["status"], "failed");
        assert_eq!(failed_plugin["complete_negative_valid"], false);
    }

    #[test]
    fn batch_call_graph_aggregates_nested_data_coverage_for_compact_and_call_sites() {
        // 1. Batch containing an unresolved external method under entry["data"]
        let batch_unresolved = classify_mcp_result(
            "get_call_graph_batch",
            &json!({
                "complete": true,
                "failed_queries": 0,
                "method_offset": 0,
                "next_method_offset": null,
                "results": [{
                    "method_id": "external.Missing.run()V",
                    "data": {
                        "projection": "call_sites",
                        "call_sites": [],
                        "root_resolution_complete": false,
                        "scan_complete": true
                    }
                }]
            }),
        );
        assert_eq!(batch_unresolved["status"], "unsupported");
        assert_eq!(batch_unresolved["complete"], false);
        assert_eq!(batch_unresolved["complete_negative_valid"], false);

        // 2. Batch with a child that has additional result pages (compact projection)
        let batch_child_paged = classify_mcp_result(
            "get_call_graph_batch",
            &json!({
                "complete": true,
                "failed_queries": 0,
                "method_offset": 0,
                "next_method_offset": null,
                "root_summaries": [{"index": 0, "status": "processed"}],
                "results": [{
                    "method_id": "sample.Hello.answer()I",
                    "data": {
                        "projection": "compact",
                        "edges": [{"caller_method_id": "a.B.c()V"}],
                        "root_resolution_complete": true,
                        "scan_complete": true,
                        "next_offset": 1,
                        "has_more": true
                    }
                }]
            }),
        );
        assert_eq!(batch_child_paged["status"], "partial");
        assert_eq!(batch_child_paged["complete"], false);
        assert_eq!(batch_child_paged["complete_negative_valid"], false);

        // 3. Batch with semantic budget exhaustion on a child
        let batch_semantic_budget = classify_mcp_result(
            "get_call_graph_batch",
            &json!({
                "complete": true,
                "failed_queries": 0,
                "method_offset": 0,
                "next_method_offset": null,
                "results": [{
                    "method_id": "sample.Hello.answer()I",
                    "data": {
                        "projection": "call_sites",
                        "call_sites": [],
                        "root_resolution_complete": true,
                        "scan_complete": true,
                        "semantic_edges": {"enabled": true, "complete": false, "budget_skips": 3}
                    }
                }]
            }),
        );
        assert_eq!(batch_semantic_budget["status"], "budget_limited");
        assert_eq!(batch_semantic_budget["complete_negative_valid"], false);

        // 4. Batch with all complete children from method_offset=0
        let batch_complete = classify_mcp_result(
            "get_call_graph_batch",
            &json!({
                "complete": true,
                "failed_queries": 0,
                "method_offset": 0,
                "next_method_offset": null,
                "results": [{
                    "method_id": "sample.Hello.answer()I",
                    "data": {
                        "projection": "compact",
                        "edges": [],
                        "root_resolution_complete": true,
                        "scan_complete": true,
                        "next_offset": null,
                        "has_more": false
                    }
                }]
            }),
        );
        assert_eq!(batch_complete["status"], "complete");
        assert_eq!(batch_complete["complete"], true);
        assert_eq!(batch_complete["complete_negative_valid"], true);
    }

    #[test]
    fn plugin_coverage_handles_running_incomplete_budget_failed_and_missing_evidence() {
        // 1. run_plugin_analysis with status="running"
        let running = classify_mcp_result(
            "run_plugin_analysis",
            &json!({"analysis_id": "analysis-1", "status": "running", "queries_completed": 0}),
        );
        assert_eq!(running["status"], "partial");
        assert_eq!(running["complete"], false);
        assert_eq!(running["complete_negative_valid"], false);

        // 2. get_plugin_analysis with result.coverage.complete=false
        let incomplete_flag = classify_mcp_result(
            "get_plugin_analysis",
            &json!({
                "status": "complete",
                "offset": 0,
                "result": {
                    "title": "Audit",
                    "items": [],
                    "coverage": {"complete": false}
                }
            }),
        );
        assert_eq!(incomplete_flag["status"], "partial");
        assert_eq!(incomplete_flag["complete_negative_valid"], false);

        // 3. Plugin coverage with status="budget_limited"
        let budget = classify_mcp_result(
            "get_plugin_analysis",
            &json!({
                "status": "complete",
                "offset": 0,
                "result": {
                    "title": "Audit",
                    "items": [],
                    "coverage": {"status": "budget_limited"}
                }
            }),
        );
        assert_eq!(budget["status"], "budget_limited");
        assert_eq!(budget["complete_negative_valid"], false);

        // 4. Plugin coverage with status="failed"
        let failed = classify_mcp_result(
            "get_plugin_analysis",
            &json!({
                "status": "complete",
                "offset": 0,
                "result": {
                    "title": "Audit",
                    "items": [],
                    "coverage": {"status": "failed"}
                }
            }),
        );
        assert_eq!(failed["status"], "failed");
        assert_eq!(failed["complete_negative_valid"], false);

        // 5. Missing coverage metadata is treated conservatively as partial
        let missing = classify_mcp_result(
            "get_plugin_analysis",
            &json!({"status": "complete", "offset": 0, "result": {"title": "Audit", "items": []}}),
        );
        assert_eq!(missing["status"], "partial");
        assert_eq!(missing["complete_negative_valid"], false);

        // 6. Real bundled plugin complete coverage (webview-sink-tracker / logical-webview-inventory / semantic-guard-summary)
        for cov in [
            json!({"status": "complete_supported_sinks", "sink_scan_complete": true, "budget_exhausted": false, "diagnostics": []}),
            json!({"status": "scanned_supported_sinks", "sink_scan_complete": true, "diagnostics": []}),
            json!({"status": "complete"}),
        ] {
            let ok = classify_mcp_result(
                "get_plugin_analysis",
                &json!({"status": "complete", "offset": 0, "result": {"title": "Plugin", "items": [], "coverage": cov}}),
            );
            assert_eq!(ok["status"], "complete", "for {cov}");
            assert_eq!(ok["complete"], true, "for {cov}");
            assert_eq!(ok["complete_negative_valid"], true, "for {cov}");
        }
    }

    #[test]
    fn attach_mcp_coverage_mutates_in_place_with_minimal_overhead_on_large_responses() {
        let mut small = json!({
            "items": [{"class_id": "a.B", "line": 1, "snippet": "hello"}],
            "offset": 0,
            "source_offset": 0,
            "started_from_beginning": true,
            "exhausted": true,
            "scan_boundary": "exhausted",
            "page_error_count": 0,
            "truncated_resources": 0,
            "errors_truncated": false,
            "page_status": {"complete": true}
        });
        let t_small = std::time::Instant::now();
        for _ in 0..1000 {
            attach_mcp_coverage("search_code", &mut small);
        }
        let small_us = t_small.elapsed().as_secs_f64() * 1_000_000.0 / 1000.0;
        assert_eq!(small["analysis_coverage"]["status"], "complete");

        let large_items: Vec<Value> = (0..500)
            .map(|i| {
                json!({
                    "class_id": format!("com.example.pkg{i}.Class{i}"),
                    "line": i + 1,
                    "snippet": "x".repeat(2048),
                    "source_hash": "0".repeat(64)
                })
            })
            .collect();
        let mut large = json!({
            "items": large_items,
            "offset": 0,
            "source_offset": 0,
            "started_from_beginning": true,
            "exhausted": true,
            "scan_boundary": "exhausted",
            "page_error_count": 0,
            "truncated_resources": 0,
            "errors_truncated": false,
            "page_status": {"complete": true}
        });
        let large_bytes = serde_json::to_vec(&large).unwrap().len();
        assert!(large_bytes > 1_000_000);
        let t_large = std::time::Instant::now();
        for _ in 0..1000 {
            attach_mcp_coverage("search_code", &mut large);
        }
        let large_us = t_large.elapsed().as_secs_f64() * 1_000_000.0 / 1000.0;
        assert_eq!(large["analysis_coverage"]["status"], "complete");
        eprintln!(
            "attach_mcp_coverage overhead: small={small_us:.2}us/call, large({large_bytes}B)={large_us:.2}us/call"
        );
    }

    #[test]
    fn call_graph_unavailable_root_body_classification_matches_direction() {
        for (body_kind, expected_callees) in [
            ("not_loaded", "unsupported"),
            ("abstract", "unsupported"),
            ("native", "unsupported"),
            ("no_code", "unsupported"),
            ("undecodable", "partial"),
        ] {
            let callees = classify_mcp_result(
                "get_call_graph",
                &json!({
                    "projection": "call_sites",
                    "direction": "callees",
                    "call_sites": [],
                    "matching_total": 0,
                    "root_resolution": "external_reference",
                    "root_resolution_complete": true,
                    "root_body": if body_kind == "not_loaded" { "not_loaded" } else { "no_code" },
                    "root_body_kind": body_kind,
                    "root_body_available": false,
                    "scan_complete": body_kind != "undecodable",
                }),
            );
            assert_eq!(callees["status"], expected_callees, "callees {body_kind}");
            assert_eq!(callees["complete"], false, "callees {body_kind}");
            assert_eq!(
                callees["complete_negative_valid"], false,
                "callees {body_kind}"
            );

            let both = classify_mcp_result(
                "get_call_graph",
                &json!({
                    "projection": "call_sites",
                    "direction": "both",
                    "call_sites": [],
                    "matching_total": 0,
                    "root_resolution": "external_reference",
                    "root_resolution_complete": true,
                    "root_body_kind": body_kind,
                    "root_body_available": false,
                    "scan_complete": body_kind != "undecodable",
                }),
            );
            assert_eq!(both["status"], "partial", "both {body_kind}");
            assert_eq!(both["complete"], false, "both {body_kind}");
            assert_eq!(both["complete_negative_valid"], false, "both {body_kind}");

            // Incoming callers query on an external/abstract/native declaration remains valid.
            if body_kind != "undecodable" {
                let callers = classify_mcp_result(
                    "get_call_graph",
                    &json!({
                        "projection": "call_sites",
                        "direction": "callers",
                        "call_sites": [],
                        "matching_total": 0,
                        "root_resolution": "external_reference",
                        "root_resolution_complete": true,
                        "root_body_kind": body_kind,
                        "root_body_available": false,
                        "scan_complete": true,
                    }),
                );
                assert_eq!(callers["status"], "complete", "callers {body_kind}");
                assert_eq!(callers["complete"], true, "callers {body_kind}");
                assert_eq!(
                    callers["complete_negative_valid"], true,
                    "callers {body_kind}"
                );
            }
        }
    }

    #[test]
    fn continuation_pages_and_method_search_boundaries_are_classified_consistently() {
        // search_method_source / search_class_source with hit_limit and scan_budget -> budget_limited
        for tool in ["search_method_source", "search_class_source"] {
            for boundary in ["hit_limit", "scan_budget", "time_budget", "output_budget"] {
                let res = classify_mcp_result(
                    tool,
                    &json!({
                        "items": [{"line": 1}],
                        "line_offset": 1,
                        "started_from_beginning": true,
                        "resumed_from_cursor": false,
                        "next_cursor": "tok",
                        "scan_complete": false,
                        "coverage_complete": false,
                        "page_boundary": boundary,
                        "coverage": {"first_line": 1, "skipped_oversized_lines": 0},
                    }),
                );
                assert_eq!(res["status"], "budget_limited", "{tool} {boundary}");
                assert_eq!(res["complete"], false, "{tool} {boundary}");
                assert_eq!(res["page_complete"], false, "{tool} {boundary}");
                assert_eq!(res["complete_negative_valid"], false, "{tool} {boundary}");
            }
        }

        // Nonempty and empty final continuation pages of identifier scan share consistent classification.
        for (label, items, total) in [
            ("nonempty_final", json!([{"symbol_name": "a"}]), 29u64),
            ("empty_tail", json!([]), 20u64),
        ] {
            let res = classify_mcp_result(
                "search_code",
                &json!({
                    "mode": "identifiers",
                    "execution_mode": "scan",
                    "items": items,
                    "total": total,
                    "matches_so_far": total,
                    "offset": 0,
                    "started_from_beginning": false,
                    "resumed_from_cursor": true,
                    "coverage_complete": true,
                    "exhausted": true,
                    "next_cursor": null,
                    "next_offset": null,
                }),
            );
            assert_eq!(res["status"], "partial", "{label}: {res}");
            assert_eq!(res["complete"], false, "{label}: {res}");
            assert_eq!(res["page_complete"], true, "{label}: {res}");
            assert_eq!(res["cumulative_scan_complete"], true, "{label}: {res}");
            assert_eq!(res["complete_negative_valid"], false, "{label}: {res}");
        }

        // First page, intermediate page, suffix page, complete positive, complete negative.
        let first = classify_mcp_result(
            "get_all_classes",
            &json!({"items": [{"class_id": "a.A"}], "total": 3, "offset": 0, "next_offset": 1}),
        );
        assert_eq!(first["status"], "partial");
        assert_eq!(first["complete"], false);
        assert_eq!(first["page_complete"], true);
        assert_eq!(first["complete_negative_valid"], false);

        let middle = classify_mcp_result(
            "get_all_classes",
            &json!({"items": [{"class_id": "a.B"}], "total": 3, "offset": 1, "next_offset": 2}),
        );
        assert_eq!(middle["status"], "partial");
        assert_eq!(middle["complete"], false);
        assert_eq!(middle["page_complete"], true);
        assert_eq!(middle["complete_negative_valid"], false);

        let suffix = classify_mcp_result(
            "get_all_classes",
            &json!({"items": [{"class_id": "a.C"}], "total": 3, "offset": 2, "next_offset": null}),
        );
        assert_eq!(suffix["status"], "partial");
        assert_eq!(suffix["complete"], false);
        assert_eq!(suffix["page_complete"], true);
        assert_eq!(suffix["complete_negative_valid"], false);

        let full_positive = classify_mcp_result(
            "get_all_classes",
            &json!({"items": [{"class_id": "a.A"}], "total": 1, "offset": 0, "next_offset": null}),
        );
        assert_eq!(full_positive["status"], "complete");
        assert_eq!(full_positive["complete"], true);
        assert_eq!(full_positive["complete_negative_valid"], false);
        assert!(full_positive.get("reason").is_none());

        let full_negative = classify_mcp_result(
            "get_all_classes",
            &json!({"items": [], "total": 0, "offset": 0, "next_offset": null}),
        );
        assert_eq!(full_negative["status"], "complete");
        assert_eq!(full_negative["complete"], true);
        assert_eq!(full_negative["complete_negative_valid"], true);
        assert!(full_negative.get("reason").is_none());
    }
}
