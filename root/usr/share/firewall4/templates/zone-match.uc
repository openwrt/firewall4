{%
	/* ahead of the routing decision, look up the device a packet will leave through;
	   a locally generated one has no input device */
	let dev = (egress == "fib") ? "fib daddr . mark oifname" : (egress || rule.local) ? "oifname" : "iifname";
-%}
{%+ if (egress == "fib" && !rule.devices_pos): -%}
	fib daddr type unicast {%+ endif -%}
{%+ if (rule.devices_pos): -%}
	{{ dev }} {{ fw4.set(rule.devices_pos) }} {%+ endif -%}
{%+ if (rule.devices_neg): -%}
	{{ dev }} != {{ fw4.set(rule.devices_neg) }} {%+ endif -%}
{%+ for (let wcndev in rule.devices_neg_wildcard): -%}
	{{ dev }} != {{ fw4.quote(wcndev) }} {%+ endfor -%}
{%+ if (rule.subnets_pos): -%}
	{{ fw4.ipproto(rule.family) }} {{ egress ? "daddr" : "saddr" }} {{ fw4.set(rule.subnets_pos) }} {%+ endif -%}
{%+ if (rule.subnets_neg): -%}
	{{ fw4.ipproto(rule.family) }} {{ egress ? "daddr" : "saddr" }} != {{ fw4.set(rule.subnets_neg) }} {%+ endif -%}
{%+ for (let subnet in rule.subnets_masked): -%}
	{{ fw4.ipproto(rule.family) }} {{ egress ? "daddr" : "saddr" }} & {{ subnet.mask }} {{ subnet.invert ? '!=' : '==' }} {{ subnet.addr }} {%+ endfor -%}
