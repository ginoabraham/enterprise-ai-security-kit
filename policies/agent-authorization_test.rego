package enterprise.agent.authz

test_allow_read if {
  allow with input as {
    "token": {"valid": true},
    "tool": {"admin": false, "scopes": ["records:read"], "amount_cents": null, "max_amount_cents": null},
    "session": {"scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_missing_scopes if {
  not allow with input as {
    "token": {"valid": true},
    "tool": {"admin": false, "amount_cents": null, "max_amount_cents": null},
    "session": {"scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_float_amount if {
  not allow with input as {
    "token": {"valid": true},
    "tool": {"admin": false, "scopes": ["records:write_limited"], "amount_cents": 10.5, "max_amount_cents": 1000},
    "session": {"scopes": ["records:write_limited"], "max_amount_cents": 1000},
  }
}

test_deny_false_amount if {
  not allow with input as {
    "token": {"valid": true},
    "tool": {"admin": false, "scopes": ["records:write_limited"], "amount_cents": false, "max_amount_cents": null},
    "session": {"scopes": ["records:write_limited"], "max_amount_cents": 1000},
  }
}
