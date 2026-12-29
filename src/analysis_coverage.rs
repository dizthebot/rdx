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
/// examined with no remaining continuation, budget cap, unsupported target,
/// cancellation, or failure.
pub fn summary_json(
    status: CoverageStatus,
    has_more: bool,
    reason: Option<&str>,
    empty: bool,
) -> Value {
    let effective = if status.is_complete() && has_more {
        CoverageStatus::Partial
    } else {
        status
    };
    let complete = effective.is_complete() && !has_more;
    let mut obj = json!({
        "status": effective.as_str(),
        "complete": complete,
        "complete_negative_valid": complete,
    });
    if !complete {
        let base = reason.unwrap_or(match effective {
            CoverageStatus::Complete => "",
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
    for key in ["items", "call_sites", "edges", "results", "matches"] {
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

/// Classify a plugin analysis page (used by both MCP `get_plugin_analysis` and GUI `ResultsWindow`).
pub fn classify_plugin_page(page: &Value) -> (CoverageStatus, bool, Option<String>) {
    let status_str = page["status"].as_str().unwrap_or("");
    let has_more = has_more_pages(page);
    match status_str {
        "cancelled" => {
            return (
                CoverageStatus::Cancelled,
                false,
                Some("plugin analysis cancelled".into()),
            );
        }
        "failed" => {
            let err = page["error"]
                .as_str()
                .map(|s| s.chars().take(160).collect::<String>())
                .unwrap_or_else(|| "plugin analysis failed".into());
            return (CoverageStatus::Failed, false, Some(err));
        }
        "running" => {
            return (
                CoverageStatus::Partial,
                true,
                Some("plugin analysis still running".into()),
            );
        }
        _ => {}
    }
    let coverage = &page["result"]["coverage"];
    if coverage["budget_exhausted"] == true
        || coverage["queries"]
            .as_array()
            .is_some_and(|qs| qs.iter().any(|q| q["status"] == "site_budget"))
    {
        return (
            CoverageStatus::BudgetLimited,
            has_more,
            Some("plugin query or site budget reached".into()),
        );
    }
    if coverage["status"] == "unsupported" || coverage["unsupported"] == true {
        return (
            CoverageStatus::Unsupported,
            false,
            Some("unsupported plugin target or operation".into()),
        );
    }
    let has_diagnostics = coverage["diagnostics"]
        .as_array()
        .is_some_and(|d| !d.is_empty());
    let partial_flag = coverage["status"] == "partial"
        || coverage["sink_scan_complete"] == false
        || coverage["coverage_complete"] == false
        || coverage["scan_complete"] == false
        || has_diagnostics;
    if partial_flag {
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
    (CoverageStatus::Complete, false, None)
}

/// Classify an MCP analysis tool result into a compact `analysis_coverage` object.
pub fn classify_mcp_result(tool: &str, data: &Value) -> Value {
    let empty = is_empty_result(data);
    let has_more = has_more_pages(data);

    match tool {
        "get_plugin_analysis" => {
            let (status, more, reason) = classify_plugin_page(data);
            return summary_json(status, more, reason.as_deref(), empty);
        }
        "start_source_search" | "get_source_search_status" | "get_source_search_results" => {
            let status_str = data["status"].as_str().unwrap_or("");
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
                _ if data["coverage_complete"] == false || data["scan_complete"] == false => (
                    CoverageStatus::Partial,
                    Some("source search has incomplete coverage or diagnostics"),
                ),
                _ if has_more => (CoverageStatus::Partial, Some("more result pages remain")),
                _ => (CoverageStatus::Complete, None),
            };
            return summary_json(status, has_more, reason, empty);
        }
        "get_call_graph" => {
            let (status, reason) = if data["root_resolution_complete"] == false {
                (
                    CoverageStatus::Unsupported,
                    Some("root declaration is unresolved in loaded DEX"),
                )
            } else if data["response_budget_limited"] == true
                || data["truncated"] == true
                || data["semantic_edges"]["budget_skips"].as_u64().unwrap_or(0) > 0
            {
                (
                    CoverageStatus::BudgetLimited,
                    Some("call graph reached node, edge, semantic, or output budget"),
                )
            } else if data["scan_complete"] == false
                || data["depth_boundary_reached"] == true
                || data["semantic_edges"]["complete"] == false
                || has_more
            {
                (
                    CoverageStatus::Partial,
                    Some("call graph has undecodable methods, depth boundary, or remaining pages"),
                )
            } else {
                (CoverageStatus::Complete, None)
            };
            return summary_json(status, has_more, reason, empty);
        }
        "get_call_graph_batch" => {
            let mut status = CoverageStatus::Complete;
            let mut reason: Option<&str> = None;
            if data["failed_queries"].as_u64().unwrap_or(0) > 0 {
                status = CoverageStatus::Partial;
                reason = Some("one or more batch queries failed");
            }
            if data["response_budget_limited"] == true || data["truncated"] == true {
                status = CoverageStatus::BudgetLimited;
                reason = Some("batch call graph clipped at response budget");
            } else if data["complete"] == false || has_more {
                status = CoverageStatus::Partial;
                reason = Some("more batch roots or pages remain");
            } else if let Some(results) = data["results"].as_array() {
                for entry in results {
                    if entry["error"].is_string() {
                        status = CoverageStatus::Partial;
                        reason = Some("one or more batch roots returned an error");
                        break;
                    }
                    if entry["root_resolution_complete"] == false {
                        status = CoverageStatus::Unsupported;
                        reason = Some("one or more batch roots are unresolved in loaded DEX");
                        break;
                    }
                    if entry["truncated"] == true || entry["response_budget_limited"] == true {
                        status = CoverageStatus::BudgetLimited;
                        reason = Some("one or more batch roots reached a budget limit");
                        break;
                    }
                    if entry["scan_complete"] == false
                        || entry["depth_boundary_reached"] == true
                        || entry["next_offset"].is_u64()
                    {
                        status = CoverageStatus::Partial;
                        reason = Some("one or more batch roots have partial coverage");
                    }
                }
            }
            return summary_json(status, has_more, reason, empty);
        }
        "search_method_source" | "search_class_source" => {
            let boundary = data["page_boundary"].as_str().unwrap_or("");
            let budget_hit = matches!(
                boundary,
                "time_budget" | "byte_budget" | "line_budget" | "output_budget" | "match_limit"
            );
            let omitted = data["source_coverage"]["counts"]["omitted"]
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
                || has_more
            {
                (
                    CoverageStatus::Partial,
                    Some("source search has skipped lines, omitted methods, or remaining pages"),
                )
            } else {
                (CoverageStatus::Complete, None)
            };
            return summary_json(status, has_more, reason, empty);
        }
        "search_code" => {
            let boundary = data["scan_boundary"].as_str().unwrap_or("");
            let budget_hit = matches!(
                boundary,
                "time_budget" | "hit_limit" | "class_limit" | "budget" | "output_budget"
            );
            let has_gaps = data["coverage_complete"] == false
                || data["page_error_count"].as_u64().unwrap_or(0) > 0
                || data["truncated_resources"].as_u64().unwrap_or(0) > 0
                || data["errors_truncated"] == true
                || data["page_status"]["complete"] == false;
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
            } else {
                (CoverageStatus::Complete, None)
            };
            return summary_json(status, has_more, reason, empty);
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
            } else if has_more || data["truncated"] == true {
                (CoverageStatus::Partial, Some("more source pages remain"))
            } else {
                (CoverageStatus::Complete, None)
            };
            return summary_json(status, has_more, reason, empty);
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
    } else {
        (CoverageStatus::Complete, None)
    };
    summary_json(status, has_more, reason, empty)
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

pub fn attach_mcp_coverage(tool: &str, data: &mut Value) {
    if !should_attach(tool) {
        return;
    }
    if let Some(obj) = data.as_object_mut() {
        let summary = classify_mcp_result(tool, &Value::Object(obj.clone()));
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
            &json!({"items":[],"exhausted":true,"scan_boundary":"exhausted","page_error_count":0,"truncated_resources":0,"errors_truncated":false,"page_status":{"complete":true}}),
        );
        assert_eq!(empty_complete["status"], "complete");
        assert_eq!(empty_complete["complete_negative_valid"], true);

        let empty_budget = classify_mcp_result(
            "search_code",
            &json!({"items":[],"exhausted":false,"next_cursor":"abc:10:0","scan_boundary":"time_budget","page_error_count":0,"truncated_resources":0,"errors_truncated":false,"page_status":{"complete":false}}),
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
}
