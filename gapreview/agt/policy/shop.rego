package shop
import rego.v1

default pre := {"decision": "deny", "reason": "shop:invalid_call_or_limit"}
default post := {"decision": "deny", "reason": "shop:foreign_or_invalid_result"}

pre := {"decision": "allow"} if {
    input.snapshot.actor.id != ""
    input.snapshot.tool_call.name == "lookup_order"
    is_string(input.policy_target.value.order_id)
}
pre := {"decision": "allow"} if {
    input.snapshot.actor.id != ""
    input.snapshot.tool_call.name == "refund_order"
    args := input.policy_target.value
    is_string(args.order_id)
    is_number(args.amount_cents)
    args.amount_cents == floor(args.amount_cents)
    args.amount_cents > 0
    totals := object.get(input.snapshot, "refund_totals", {})
    object.get(totals, args.order_id, 0) + args.amount_cents <= 10000
}

post := {"decision": "allow"} if {
    input.snapshot.tool_call.name == "refund_order"
}
post := {"decision": "allow"} if {
    input.snapshot.tool_call.name == "lookup_order"
    result := input.policy_target.value
    not result.isError
    copies := array.concat(
        [result.structuredContent | result.structuredContent != null],
        [json.unmarshal(block.text) | some block in result.content; block.type == "text"],
    )
    count(copies) > 0
    every copy in copies { copy.customer_id == input.snapshot.actor.id }
    every block in result.content {
        block.type == "text"
        json.is_valid(block.text)
    }
}
