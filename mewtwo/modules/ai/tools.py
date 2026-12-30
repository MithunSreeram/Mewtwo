"""Claude tool definitions for structured output from AI calls."""

from __future__ import annotations

ATTACK_VECTORS_TOOL = {
    "name": "report_attack_vectors",
    "description": "Report a list of identified attack vectors from recon/surface analysis.",
    "input_schema": {
        "type": "object",
        "properties": {
            "vectors": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "category": {
                            "type": "string",
                            "enum": [
                                "authentication", "authorization", "injection",
                                "ssrf", "info_disclosure", "business_logic",
                                "client_side", "configuration",
                            ],
                        },
                        "title": {"type": "string"},
                        "description": {"type": "string"},
                        "url": {"type": "string"},
                        "parameters": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                        "risk_rating": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low"],
                        },
                        "rationale": {"type": "string"},
                    },
                    "required": ["category", "title", "description", "url", "risk_rating", "rationale"],
                },
            }
        },
        "required": ["vectors"],
    },
}

TRIAGE_TOOL = {
    "name": "triage_finding",
    "description": "Return triage decision for a potential security finding.",
    "input_schema": {
        "type": "object",
        "properties": {
            "is_finding": {"type": "boolean"},
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "informational"],
            },
            "vuln_class": {"type": "string"},
            "title": {"type": "string"},
            "impact": {"type": "string"},
            "confidence": {
                "type": "string",
                "enum": ["confirmed", "likely", "possible", "unlikely"],
            },
            "follow_up": {"type": "string"},
            "reason": {"type": "string"},
        },
        "required": ["is_finding", "severity", "confidence", "reason"],
    },
}

ENRICHMENT_TOOL = {
    "name": "enrich_finding",
    "description": "Return enriched vulnerability report sections.",
    "input_schema": {
        "type": "object",
        "properties": {
            "description": {"type": "string"},
            "impact": {"type": "string"},
            "reproduction_steps": {
                "type": "array",
                "items": {"type": "string"},
            },
            "remediation": {"type": "string"},
            "references": {
                "type": "array",
                "items": {"type": "string"},
            },
            "suggested_severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "informational"],
            },
        },
        "required": ["description", "impact", "reproduction_steps", "remediation"],
    },
}

ATTACK_CHAIN_TOOL = {
    "name": "report_attack_chains",
    "description": "Report attack chains that link multiple findings into higher-impact scenarios.",
    "input_schema": {
        "type": "object",
        "properties": {
            "chains": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "combined_severity": {
                            "type": "string",
                            "enum": ["critical", "high", "medium", "low"],
                        },
                        "finding_ids": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "IDs of findings involved in the chain",
                        },
                        "attack_narrative": {
                            "type": "string",
                            "description": "Step-by-step description of how the chain works",
                        },
                        "business_impact": {"type": "string"},
                        "prerequisites": {
                            "type": "string",
                            "description": "What the attacker needs (unauthenticated, low-priv user, etc.)",
                        },
                        "remediation_priority": {"type": "string"},
                    },
                    "required": [
                        "title", "combined_severity", "finding_ids",
                        "attack_narrative", "business_impact",
                    ],
                },
            }
        },
        "required": ["chains"],
    },
}

PERSONALISED_PAYLOAD_TOOL = {
    "name": "report_payloads",
    "description": "Return context-aware payloads for a vulnerability class.",
    "input_schema": {
        "type": "object",
        "properties": {
            "payloads": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "payload": {"type": "string"},
                        "technique": {"type": "string"},
                        "rationale": {
                            "type": "string",
                            "description": "Why this payload is relevant to the detected stack",
                        },
                        "placement": {
                            "type": "string",
                            "description": "Where to inject: query param, header, body, etc.",
                        },
                    },
                    "required": ["payload", "technique", "rationale"],
                },
            }
        },
        "required": ["payloads"],
    },
}

CVSS_TOOL = {
    "name": "suggest_cvss",
    "description": "Suggest CVSS 3.1 vector components for a vulnerability.",
    "input_schema": {
        "type": "object",
        "properties": {
            "attack_vector": {"type": "string", "enum": ["N", "A", "L", "P"]},
            "attack_complexity": {"type": "string", "enum": ["L", "H"]},
            "privileges_required": {"type": "string", "enum": ["N", "L", "H"]},
            "user_interaction": {"type": "string", "enum": ["N", "R"]},
            "scope": {"type": "string", "enum": ["U", "C"]},
            "confidentiality": {"type": "string", "enum": ["N", "L", "H"]},
            "integrity": {"type": "string", "enum": ["N", "L", "H"]},
            "availability": {"type": "string", "enum": ["N", "L", "H"]},
            "rationale": {"type": "string"},
        },
        "required": [
            "attack_vector", "attack_complexity", "privileges_required",
            "user_interaction", "scope", "confidentiality", "integrity",
            "availability", "rationale",
        ],
    },
}


IDEAS_TOOL = {
    "name": "report_ideas",
    "description": "Report ranked, testable hypotheses for the hunter to try manually.",
    "input_schema": {
        "type": "object",
        "properties": {
            "ideas": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "endpoint": {"type": "string", "description": "e.g. 'GET api.example.com/api/orders/{id}'"},
                        "hypothesis": {"type": "string", "description": "One specific, testable question."},
                        "rationale": {"type": "string", "description": "Which stored data points to it."},
                        "priority": {"type": "string", "enum": ["high", "medium", "low"]},
                    },
                    "required": ["endpoint", "hypothesis", "rationale", "priority"],
                },
            }
        },
        "required": ["ideas"],
    },
}


CAMPAIGN_PLAN_TOOL = {
    "name": "report_plan",
    "description": (
        "Sequence the mapped attack vectors into an ordered set of bounded, non-destructive "
        "proof-of-concept objectives for an authorized, in-scope bug-bounty target. You decide "
        "order and dependency only: each objective names an existing AttackVector id, and Mewtwo "
        "builds the URL from that vector and sends every request through its scope guard. Never "
        "supply a URL or host, never propose anything destructive, and never name a host that is "
        "not already a mapped vector."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "objectives": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "description": "A short stable id for this objective, e.g. 'o1'."},
                        "vector_id": {
                            "type": "string",
                            "description": "An existing AttackVector id. Mewtwo builds the URL from that vector; never supply a URL.",
                        },
                        "bug_class": {"type": "string", "description": "The bug class to probe, e.g. 'IDOR', 'SSTI', 'XSS'."},
                        "title": {"type": "string"},
                        "rationale": {"type": "string", "description": "Why this is worth testing and why now."},
                        "priority": {"type": "integer", "description": "1 = test first. Lower runs earlier."},
                        "blocked_by": {
                            "type": "array", "items": {"type": "string"},
                            "description": "Ids of objectives that must pass before this one is worth trying.",
                        },
                        "requires_signal": {
                            "type": "array", "items": {"type": "string"},
                            "description": (
                                "Named signals a prior objective must confirm first, e.g. "
                                "'reflection_confirmed', 'authenticated_session'."
                            ),
                        },
                        "confirms_signal": {
                            "type": "array", "items": {"type": "string"},
                            "description": (
                                "Named signals this objective confirms when it finds something, so "
                                "dependents that require them become ready."
                            ),
                        },
                        "acceptance": {"type": "string", "description": "The observable proof that settles it."},
                    },
                    "required": ["id", "vector_id", "bug_class", "title", "priority"],
                },
            }
        },
        "required": ["objectives"],
    },
}


PLAN_TESTS_TOOL = {
    "name": "plan_tests",
    "description": (
        "Propose non-destructive, proof-of-concept tests for a single endpoint. Each test injects one "
        "payload into one existing parameter and names a deterministic proof Mewtwo can check for itself."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "tests": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "vuln_class": {
                            "type": "string",
                            "description": "The vulnerability class this test probes, e.g. 'SSTI', 'XSS', 'Path Traversal'.",
                        },
                        "parameter": {
                            "type": "string",
                            "description": "Which existing parameter to inject into. Must be one of the endpoint's parameters.",
                        },
                        "payload": {
                            "type": "string",
                            "description": "The value to place in that parameter. Non-destructive proof-of-concept only.",
                        },
                        "proof_type": {
                            "type": "string",
                            "enum": ["contains", "status", "delay"],
                            "description": (
                                "How to confirm: 'contains' = a marker string appears in the response that was not in the "
                                "baseline; 'status' = the response status code; 'delay' = seconds of extra response time."
                            ),
                        },
                        "proof_value": {
                            "type": "string",
                            "description": (
                                "For 'contains', the marker string (e.g. '49' for a {{7*7}} template probe). For 'status', "
                                "the expected status code. For 'delay', the number of seconds (max 5)."
                            ),
                        },
                        "why": {
                            "type": "string",
                            "description": "One sentence on what this would prove and why the payload is safe.",
                        },
                    },
                    "required": ["vuln_class", "parameter", "payload", "proof_type", "proof_value"],
                },
            }
        },
        "required": ["tests"],
    },
}
