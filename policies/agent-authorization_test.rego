package enterprise.agent.authz

test_allow_read if {
  allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {
      "admin": false,
      "scopes": ["records:read"],
      "allowed_arguments": ["record_id"],
      "arguments": {"record_id": "REC-1"},
      "amount_cents": null,
      "max_amount_cents": null,
    },
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_allow_bounded_write if {
  allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {
      "admin": false,
      "scopes": ["records:write_limited"],
      "allowed_arguments": ["record_id", "amount_cents"],
      "arguments": {"record_id": "REC-1", "amount_cents": 500},
      "amount_cents": 500,
      "max_amount_cents": 1000,
    },
    "session": {"tenant_id": "tenant-a", "scopes": ["records:write_limited"], "max_amount_cents": 1000},
  }
}

test_deny_missing_scopes if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "amount_cents": null, "max_amount_cents": null},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_empty_scopes if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "scopes": [], "amount_cents": null, "max_amount_cents": null},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_float_amount if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "scopes": ["records:write_limited"], "amount_cents": 10.5, "max_amount_cents": 1000},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:write_limited"], "max_amount_cents": 1000},
  }
}

test_deny_false_amount if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "scopes": ["records:write_limited"], "amount_cents": false, "max_amount_cents": null},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:write_limited"], "max_amount_cents": 1000},
  }
}

test_deny_string_and_object_limits if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "scopes": ["records:write_limited"], "amount_cents": 10, "max_amount_cents": "1000"},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:write_limited"], "max_amount_cents": {}},
  }
}

test_deny_kill_switch_engaged if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": true,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {"admin": false, "scopes": ["records:read"], "amount_cents": null, "max_amount_cents": null},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_cross_tenant if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-b"},
    "tool": {"admin": false, "scopes": ["records:read"], "amount_cents": null, "max_amount_cents": null},
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}

test_deny_unexpected_argument if {
  not allow with input as {
    "token": {"valid": true},
    "kill_switch": false,
    "resource": {"tenant_id": "tenant-a"},
    "tool": {
      "admin": false,
      "scopes": ["records:read"],
      "allowed_arguments": ["record_id"],
      "arguments": {"record_id": "REC-1", "extra": true},
      "amount_cents": null,
      "max_amount_cents": null,
    },
    "session": {"tenant_id": "tenant-a", "scopes": ["records:read"], "max_amount_cents": 1000},
  }
}
