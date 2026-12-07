#!/usr/bin/env python3
"""Helper script to extract functions from server.py into module files."""

import re
from pathlib import Path

SERVER_PY = Path('/home/pwn/openswarm/server/server.py')
MODULES_DIR = Path('/home/pwn/openswarm/server/tools')

# Read server.py
content = SERVER_PY.read_text()
lines = content.split('\n')

# Define function ranges for each module
# Format: (module_name, start_line, end_line, description)
MODULE_RANGES = [
    # State/Utilities (already done in state.py)
    ("state", 1, 280, "Imports, constants, locks, path helpers, atomic writes, logging"),
    
    # Scope enforcement (moved to state.py)
    ("scope", 286, 500, "Sanitize, slugify, engagement path, scope patterns, _scope_blocked"),
    
    # Findings operations
    ("findings", 807, 1650, "findings_init through list_wstg_categories"),
    
    # Finding mutations
    ("findings_mutations", 1790, 1650, "log_finding, update_finding"),
    
    # Scope registration
    ("scope_reg", 2049, 2350, "register_scope, get_scope, register_scope_batch, parse_scope_table"),
    
    # Engagement config
    ("engagement_config", 2343, 2800, "load_engagement_config, get_engagement_config, get_engagement_rules"),
    
    # Tracking
    ("tracking", 2805, 3350, "track_test, track_tool, track_judge_review, track_qa_review, get_tool_coverage, get_coverage"),
    
    # Findings queries
    ("findings_queries", 3270, 3350, "get_findings, get_judge_data"),
    
    # Report generation
    ("reporting", 3689, 4760, "_load_engagement_data, _get_phase_brainstorming, phase_gate_check, generate_report"),
    
    # Code analysis
    ("code_analysis", 4768, 4900, "start_code_analysis, save_code_analysis, get_code_analysis"),
    
    # Checkpoints
    ("checkpoints", 4888, 5500, "checkpoint functions, git_checkpoint, git_rollback"),
    
    # Exploitation queue
    ("exploitation", 5454, 5850, "create_exploitation_queue, get_exploitation_queue, mark_exploited, validate_exploitation_queue"),
    
    # Deliverables
    ("deliverables", 5872, 6000, "save_deliverable, get_deliverable, list_deliverables"),
    
    # POC validation
    ("poc", 6007, 8420, "get_witness_payloads, get_evidence_checklist, get_slot_types, get_browser_profile, _checkpoint_path_is_excluded, _collect_checkpoint_files, _git_capture, _drop_gitignored_files, _collect_checkpoint_files, git_checkpoint, git_rollback, get_engagement_status, get_audit_log, create_task_tree, add_task_node, update_task_node, get_task_tree, get_subtree, get_task_summary, parse_tool_output, ingest_tool_file, prioritize_endpoints, get_priority_queue, identify_waf, get_waf_bypass, list_waf_vendors, add_graph_node, add_graph_edge, query_graph, find_chains, get_graph_summary, _shell_injection_reason, _poc_command_is_mutating, _poc_forbidden_argument, _PocCommandPlan, _poc_redirect_path, _parse_poc_command, _execute_poc_plan, _generate_poc_token, _write_curated_poc_report, _curl_to_raw_request, _save_poc_evidence, _extract_context_line, _verify_poc_token, _poc_audit_log, _extract_base_url, _inject_payload_into_url, _build_poc_command, _ensure_probe_flags, _extract_curl_body, _run_curl, _consensus_oracle, _differs_from_control, _run_payload, _check_consensus, _check_reproducibility, validate_poc, validate_finding_poc"),
    
    # Shell verification
    ("shell_verify", 8886, 8900, "_validate_shell_arg, verify_tool_result"),
    
    # Context compression
    ("compression", 8911, 8950, "compress_phase_context, get_engagement_summary"),
    
    # GraphQL
    ("graphql", 8940, 9100, "call_graphql_introspect"),
    
    # Prompt injection
    ("prompt_injection", 9081, 9110, "detect_prompt_injection"),
    
    # Agent notes
    ("agent_notes", 9104, 9260, "write_agent_notes, read_agent_notes"),
    
    # CVSS
    ("cvss", 9250, 9300, "parse_cvss_vector, get_cvss_breakdown, cvss_to_severity"),
    
    # Bug bounty reports
    ("bug_bounty", 9291, 9620, "generate_bug_report, extract_reproduction_steps, extract_impacts, extract_fixes, generate_bug_bounty_reports, generate_index, register_bug_bounty_report_tool"),
    
    # Burp
    ("burp", 9620, 9760, "burp_send_request"),
    
    # Payloads
    ("payloads", 9749, 10310, "payload categories, list_payload_categories, list_payload_files, payloads_for_agent, read_payload_file, _fuzzy_suggest, _list_category"),
    
    # WAF knowledge
    ("waf_knowledge", 10396, 10490, "list_waf_knowledge_base, read_waf_config, read_waf_file, waf_knowledge_for_agent"),
    
    # Research papers
    ("research", 10478, 10510, "list_research_papers, read_research_paper"),
    
    # WSTG
    ("wstg", 10493, 10510, "wstg_for_agent, sink_for_agent"),
    
    # Main
    ("main", 10515, 10515, "main"),
]

def print_module_plan():
    for name, start, end, desc in MODULE_RANGES:
        print(f"{name:20s} lines {start:4d}-{end:4d}: {desc}")

if __name__ == '__main__':
    print_module_plan()