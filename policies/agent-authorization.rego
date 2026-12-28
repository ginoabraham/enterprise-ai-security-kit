# Original default-deny authorization policy for Open Policy Agent.
# This file is original kit material. It is not copied from GATE or OPA.
package enterprise.agent.authz

default allow := false

allow if {
  input.token.valid == true
  input.kill_switch == false
  input.tool.admin == false
  tenant_matches
  required_scopes_present
  arguments_allowed
  amount_within_limit
}

tenant_matches if {
  is_string(input.session.tenant_id)
  input.session.tenant_id != ""
  input.session.tenant_id == input.resource.tenant_id
}

required_scopes_present if {
  is_array(input.tool.scopes)
  is_array(input.session.scopes)
  count(input.tool.scopes) > 0
  required := {s | s := input.tool.scopes[_]}
  granted := {s | s := input.session.scopes[_]}
  required - granted == set()
}

arguments_allowed if {
  not input.tool.arguments
}

arguments_allowed if {
  is_object(input.tool.arguments)
  is_array(input.tool.allowed_arguments)
  provided := {k | input.tool.arguments[k]}
  allowed := {a | a := input.tool.allowed_arguments[_]}
  provided - allowed == set()
}

non_negative_int(value) if {
  is_number(value)
  floor(value) == value
  value >= 0
}

amount_within_limit if {
  input.tool.amount_cents == null
  input.tool.max_amount_cents == null
}

amount_within_limit if {
  non_negative_int(input.tool.amount_cents)
  non_negative_int(input.session.max_amount_cents)
  non_negative_int(input.tool.max_amount_cents)
  input.tool.amount_cents <= input.session.max_amount_cents
  input.tool.amount_cents <= input.tool.max_amount_cents
}
