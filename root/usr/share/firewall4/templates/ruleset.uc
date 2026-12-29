{%
	let flowtable_devices = fw4.resolve_offload_devices();
	let available_helpers = filter(fw4.helpers(), h => h.available);
	let defined_ipsets = fw4.ipsets();
	let zones_with_limits = filter(fw4.zones(), z => z.log_limit);
-%}

table inet fw4
flush table inet fw4
{% for (let name in fw4.loaded_flowtables()): %}
delete flowtable inet fw4 {{ name }}
{% endfor %}
{% for (let name in fw4.changed_sets()): %}
delete set inet fw4 {{ name }}
{% endfor %}
{% fw4.includes('ruleset-prepend') %}

table inet fw4 {
{% if (length(flowtable_devices) > 0): %}
	#
	# Flowtable
	#

	flowtable ft {
		hook ingress priority 0;
		devices = {{ fw4.set(flowtable_devices, true) }};
		counter;
{% if (fw4.default_option("flow_offloading_hw")): %}
		flags offload;
{% endif %}
	}


{% endif %}
{% if (length(available_helpers)): %}
	#
	# CT helper definitions
	#

{%  for (let helper in available_helpers): %}
{%   for (let proto in helper.proto): %}
	ct helper {{ helper.name }} {
		type {{ fw4.quote(helper.name, true) }} protocol {{ proto.name }};
	}

{%   endfor %}
{%  endfor %}

{% endif %}
{% if (length(defined_ipsets)): %}
	#
	# Set definitions
	#

{%  for (let set in defined_ipsets): %}
	set {{ set.name }} {
{%   if (set.comment): %}
		comment {{ fw4.quote(set.comment, true) }}
{%   endif %}
		type {{ fw4.concat(set.types) }}
{%   if (set.maxelem > 0): %}
		size {{ set.maxelem }}
{%   endif %}
{%   if (set.timeout > 0): %}
		timeout {{ set.timeout }}s
{%   endif %}
{%   if (set.counters): %}
		counter
{%   endif %}
{%   if (set.interval): %}
		auto-merge
{%   endif %}
{%   if (set.flags): %}
		flags {{ join(',', set.flags) }}
{%   endif %}
{%   fw4.print_setentries(set) %}
	}

{%  endfor %}

{% endif %}
	#
	# Defines
	#

{% for (let zone in fw4.zones()): %}
	define {{ fw4.zone_symbol(zone) }}_devices = {{ fw4.set(zone.match_devices, true) }}
	define {{ fw4.zone_symbol(zone) }}_subnets = {{ fw4.set(zone.match_subnets, true) }}

{% endfor %}

{% if (length(zones_with_limits)): %}
	#
	# Limits
	#

{%   for (let zone in zones_with_limits): %}
	limit {{ fw4.zone_symbol(zone) }}.log_limit {
		comment "{{ zone.name }} log limit"
		rate {{ zone.log_limit.rate }}/{{ zone.log_limit.unit }}
	}

{%   endfor %}

{% endif %}
	#
	# User includes
	#

	include "/etc/nftables.d/*.nft"
{% fw4.includes('table-prepend') %}


	#
	# Filter rules
	#

	chain input {
		type filter hook input priority filter; policy {{ fw4.input_policy(true) }};

		iif "lo" accept comment "!fw4: Accept traffic from loopback"

{% fw4.includes('chain-prepend', 'input') %}
		ct state vmap { established : accept, related : accept{% if (fw4.default_option("drop_invalid")): %}, invalid : drop{% endif %} } comment "!fw4: Handle inbound flows"
{% if (fw4.default_option("synflood_protect") && fw4.default_option("synflood_rate")): %}
		tcp flags & (fin | syn | rst | ack) == syn jump syn_flood comment "!fw4: Rate limit TCP syn packets"
{% endif %}
{% for (let rule in fw4.rules("input")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% for (let zone in fw4.zones()): for (let rule in zone.match_rules): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule, direction: "input" }) %}
{% endfor; endfor %}
{% fw4.includes('chain-append', 'input') %}
{% if (fw4.input_policy() == "reject"): %}
		jump handle_reject
{% endif %}
	}

	chain forward {
		type filter hook forward priority filter; policy {{ fw4.forward_policy(true) }};

{% if (length(flowtable_devices) > 0): %}
		meta l4proto { tcp, udp } jump flow_offload;
{% endif %}
{% fw4.includes('chain-prepend', 'forward') %}
		ct state vmap { established : accept, related : accept{% if (fw4.default_option("drop_invalid")): %}, invalid : drop{% endif %} } comment "!fw4: Handle forwarded flows"
{% for (let rule in fw4.rules("forward")): %}
		{%+ include("rule.uc", { fw4, zone: (rule.src?.zone?.log_limit ? rule.src.zone : rule.dest?.zone), rule }) %}
{% endfor %}
{% for (let zone in fw4.zones()): for (let rule in zone.match_rules): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule, direction: "forward" }) %}
{% endfor; endfor %}
{% fw4.includes('chain-append', 'forward') %}
{% if (fw4.forward_policy() == "reject"): %}
		jump handle_reject
{% endif %}
	}

{% if (length(flowtable_devices) > 0): %}
	chain flow_offload {
{% fw4.includes('chain-prepend', 'flow_offload') %}
		flow offload @ft;
	}
{% endif %}

	chain output {
		type filter hook output priority filter; policy {{ fw4.output_policy(true) }};

		oif "lo" accept comment "!fw4: Accept traffic towards loopback"

{% fw4.includes('chain-prepend', 'output') %}
		ct state vmap { established : accept, related : accept{% if (fw4.default_option("drop_invalid")): %}, invalid : drop{% endif %} } comment "!fw4: Handle outbound flows"
{% for (let rule in fw4.rules("output")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% for (let zone in fw4.zones()): %}
{%  for (let rule in zone.match_rules): %}
{%   if (zone.dflags.helper): %}
{%    let devices_pos = fw4.filter_loopback_devs(rule.devices_pos, true); %}
{%    let subnets_pos = fw4.filter_loopback_addrs(rule.subnets_pos, true); %}
{%    if (devices_pos || subnets_pos): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule: { ...rule, devices_pos, subnets_pos }, direction: "helper" }) %}
{%    endif %}
{%   endif %}
		{%+ include("zone-jump.uc", { fw4, zone, rule, direction: "output" }) %}
{%  endfor %}
{% endfor %}
{% fw4.includes('chain-append', 'output') %}
{% if (fw4.output_policy() == "reject"): %}
		jump handle_reject
{% endif %}
	}

	chain prerouting {
		type filter hook prerouting priority filter; policy accept;
{% fw4.includes('chain-prepend', 'prerouting') %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags.helper): %}
{%   for (let rule in zone.match_rules): %}
{%    let devices_pos = fw4.filter_loopback_devs(rule.devices_pos, false); %}
{%    let subnets_pos = fw4.filter_loopback_addrs(rule.subnets_pos, false); %}
{%    if (rule.devices_neg || rule.subnets_neg || devices_pos || subnets_pos): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule: { ...rule, devices_pos, subnets_pos }, direction: "helper" }) %}
{%    endif %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'prerouting') %}
	}

	chain handle_reject {
{% fw4.includes('chain-prepend', 'handle_reject') %}
{% fw4.includes('chain-append', 'handle_reject') %}
		meta l4proto tcp reject with {{
			(fw4.default_option("tcp_reject_code") != "tcp-reset")
				? `icmpx type ${fw4.default_option("tcp_reject_code")}`
				: "tcp reset"
		}} comment "!fw4: Reject TCP traffic"
		reject with {{
			(fw4.default_option("any_reject_code") != "tcp-reset")
				? `icmpx type ${fw4.default_option("any_reject_code")}`
				: "tcp reset"
		}} comment "!fw4: Reject any other traffic"
	}

{% if (fw4.default_option("synflood_protect") && fw4.default_option("synflood_rate")):
	let r = fw4.default_option("synflood_rate");
	let b = fw4.default_option("synflood_burst");
%}
	set syn_flood_rate {
		type ifname
		flags dynamic,timeout
		timeout 1m
	}

	chain syn_flood {
{% fw4.includes('chain-prepend', 'syn_flood') %}
		add @syn_flood_rate { iifname limit rate {{ r.rate }}/{{ r.unit }}
		{%- if (b): %} burst {{ b }} packets{% endif %} } return comment "!fw4: Accept SYN packets below rate-limit"
{% fw4.includes('chain-append', 'syn_flood') %}
		drop comment "!fw4: Drop excess packets"
	}

{% endif %}
{% for (let zone in fw4.zones()): %}
	chain input_{{ zone.name }} {
{%  fw4.includes('chain-prepend', `input_${zone.name}`) %}
{%  for (let rule in fw4.rules(`input_${zone.name}`)): %}
		{%+ include("rule.uc", { fw4, zone, rule }) %}
{%  endfor %}
{%  if (zone.dflags.dnat): %}
		ct status dnat accept comment "!fw4: Accept port redirections"
{%  endif %}
{%  fw4.includes('chain-append', `input_${zone.name}`) %}
		jump {{ fw4.verdict_chain(`${zone.input}_from_${zone.name}`) }}
	}

	chain output_{{ zone.name }} {
{%  fw4.includes('chain-prepend', `output_${zone.name}`) %}
{%  for (let rule in fw4.rules(`output_${zone.name}`)): %}
		{%+ include("rule.uc", { fw4, zone, rule }) %}
{%  endfor %}
{%  fw4.includes('chain-append', `output_${zone.name}`) %}
		jump {{ fw4.verdict_chain(`${zone.output}_to_${zone.name}`) }}
	}

	chain forward_{{ zone.name }} {
{%  fw4.includes('chain-prepend', `forward_${zone.name}`) %}
{%  for (let rule in fw4.rules(`forward_${zone.name}`)): %}
		{%+ include("rule.uc", { fw4, zone, rule }) %}
{%  endfor %}
{%  if (zone.dflags.dnat): %}
		ct status dnat accept comment "!fw4: Accept port forwards"
{%  endif %}
{%  fw4.includes('chain-append', `forward_${zone.name}`) %}
		jump {{ fw4.verdict_chain(`${zone.forward}_to_${zone.name}`) }}
{%  if (fw4.forward_policy() != "accept" && (zone.log & 1)): %}
		{%+ if (zone.log_limit): %}limit name "{{ fw4.zone_symbol(zone) }}.log_limit" {%+ endif -%}
		log prefix "{{ fw4.forward_policy() }} {{ zone.name }} forward: "
{%  endif %}
	}

{%  if (zone.dflags.helper): %}
	chain helper_{{ zone.name }} {
{%   fw4.includes('chain-prepend', `helper_${zone.name}`) %}
{%   for (let rule in fw4.rules(`helper_${zone.name}`)): %}
		{%+ include("rule.uc", { fw4, zone, rule }) %}
{%   endfor %}
{%   fw4.includes('chain-append', `helper_${zone.name}`) %}
	}

{%  endif %}
{%  for (let verdict in ["accept", "reject", "drop"]): for (let egress in [false, true]): %}
{%   if (zone[egress ? "dflags" : "sflags"][verdict]): %}
{%    let name = `${verdict}_${egress ? "to" : "from"}_${zone.name}`; %}
{%    let log_name = fw4.verdict_chain(name); %}
{%    if (log_name != name): %}
	chain {{ log_name }} {
{%     for (let rule in zone.match_rules): %}
		{%+ include("zone-log.uc", { fw4, zone, rule, egress, verdict }) %}
{%     endfor %}
		jump {{ name }}
	}

{%    endif %}
	chain {{ name }} {
{%    fw4.includes('chain-prepend', name) %}
{%    for (let rule in zone.match_rules): %}
{%     if (egress && !fw4.default_option("drop_invalid") && verdict == "accept" && !zone.masq_allow_invalid &&
           ((zone.masq && rule.family != 6) || (zone.masq6 && rule.family != 4))): %}
		{%+ include("zone-drop-invalid.uc", { fw4, zone, rule }) %}
{%     endif %}
		{%+ include("zone-verdict.uc", { fw4, zone: (log_name != name) ? { ...zone, log: 0 } : zone, rule, egress, verdict }) %}
{%    endfor %}
{%    fw4.includes('chain-append', name) %}
	}

{%   endif %}
{%  endfor; endfor %}
{% endfor %}

	#
	# NAT rules
	#

	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
{% fw4.includes('chain-prepend', 'dstnat') %}
{% for (let redirect in fw4.redirects("dstnat")): %}
		{%+ include("redirect.uc", { fw4, zone: null, redirect }) %}
{% endfor %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags.dnat || zone.dflags.npt): %}
{%   for (let rule in zone.match_rules): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule, direction: "dstnat" }) %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'dstnat') %}
	}

	chain srcnat {
		type nat hook postrouting priority srcnat; policy accept;
{% fw4.includes('chain-prepend', 'srcnat') %}
{% for (let redirect in fw4.redirects("srcnat")): %}
		{%+ include("redirect.uc", { fw4, zone: null, redirect }) %}
{% endfor %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags.snat): %}
{%   for (let rule in zone.match_rules): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule, direction: "srcnat" }) %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'srcnat') %}
	}

{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags.dnat || zone.dflags.npt): %}
	chain dstnat_{{ zone.name }} {
{%   fw4.includes('chain-prepend', `dstnat_${zone.name}`) %}
{%   for (let redirect in fw4.redirects(`dstnat_${zone.name}`)): %}
		{%+ include("redirect.uc", { fw4, zone, redirect }) %}
{%   endfor %}
{%   fw4.includes('chain-append', `dstnat_${zone.name}`) %}
	}

{%  endif %}
{%  if (zone.dflags.snat): %}
	chain srcnat_{{ zone.name }} {
{%   fw4.includes('chain-prepend', `srcnat_${zone.name}`) %}
{%   for (let redirect in fw4.redirects(`srcnat_${zone.name}`)): %}
		{%+ include("redirect.uc", { fw4, zone, redirect }) %}
{%   endfor %}
{%   if (zone.masq): %}
{%    for (let saddrs in zone.masq4_src_subnets): %}
{%     for (let daddrs in zone.masq4_dest_subnets): %}
		{%+ include("zone-masq.uc", { fw4, zone, family: 4, saddrs, daddrs }) %}
{%     endfor %}
{%    endfor %}
{%   endif %}
{%   if (zone.masq6): %}
{%    for (let saddrs in zone.masq6_src_subnets): %}
{%     for (let daddrs in zone.masq6_dest_subnets): %}
		{%+ include("zone-masq.uc", { fw4, zone, family: 6, saddrs, daddrs }) %}
{%     endfor %}
{%    endfor %}
{%   endif %}
{%   fw4.includes('chain-append', `srcnat_${zone.name}`) %}
	}

{%  endif %}
{% endfor %}

	#
	# Raw rules (notrack)
	#

	chain raw_prerouting {
		type filter hook prerouting priority raw; policy accept;
{% fw4.includes('chain-prepend', 'raw_prerouting') %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags["notrack"]): %}
{%   for (let rule in zone.match_rules): %}
{%    let devices_pos = fw4.filter_loopback_devs(rule.devices_pos, false); %}
{%    let subnets_pos = fw4.filter_loopback_addrs(rule.subnets_pos, false); %}
{%    if (rule.devices_neg || rule.subnets_neg || devices_pos || subnets_pos): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule: { ...rule, devices_pos, subnets_pos }, direction: "notrack" }) %}
{%    endif %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'raw_prerouting') %}
	}

	chain raw_output {
		type filter hook output priority raw; policy accept;
{% fw4.includes('chain-prepend', 'raw_output') %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.dflags["notrack"]): %}
{%   for (let rule in zone.match_rules): %}
{%    let devices_pos = fw4.filter_loopback_devs(rule.devices_pos, true); %}
{%    let subnets_pos = fw4.filter_loopback_addrs(rule.subnets_pos, true); %}
{%    if (devices_pos || subnets_pos): %}
		{%+ include("zone-jump.uc", { fw4, zone, rule: { ...rule, devices_pos, subnets_pos }, direction: "notrack" }) %}
{%    endif %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'raw_output') %}
	}

{% for (let zone in fw4.zones()): %}
{%   if (zone.dflags.notrack): %}
	chain notrack_{{ zone.name }} {
{% fw4.includes('chain-prepend', `notrack_${zone.name}`) %}
{% for (let rule in fw4.rules(`notrack_${zone.name}`)): %}
		{%+ include("rule.uc", { fw4, zone, rule }) %}
{% endfor %}
{% fw4.includes('chain-append', `notrack_${zone.name}`) %}
	}

{%   endif %}
{% endfor %}

	#
	# Mangle rules
	#

	chain mangle_prerouting {
		type filter hook prerouting priority mangle; policy accept;
{% fw4.includes('chain-prepend', 'mangle_prerouting') %}
{% for (let rule in fw4.rules("mangle_prerouting")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% fw4.includes('chain-append', 'mangle_prerouting') %}
	}

	chain mangle_postrouting {
		type filter hook postrouting priority mangle; policy accept;
{% fw4.includes('chain-prepend', 'mangle_postrouting') %}
{% for (let rule in fw4.rules("mangle_postrouting")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.mtu_fix): %}
{%   for (let rule in zone.match_rules): %}
		{%+ include("zone-mssfix.uc", { fw4, zone, rule, egress: true }) %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'mangle_postrouting') %}
	}

	chain mangle_input {
		type filter hook input priority mangle; policy accept;
{% fw4.includes('chain-prepend', 'mangle_input') %}
{% for (let rule in fw4.rules("mangle_input")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% fw4.includes('chain-append', 'mangle_input') %}
	}

	chain mangle_output {
		type route hook output priority mangle; policy accept;
{% fw4.includes('chain-prepend', 'mangle_output') %}
{% for (let rule in fw4.rules("mangle_output")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% fw4.includes('chain-append', 'mangle_output') %}
	}

	chain mangle_forward {
		type filter hook forward priority mangle; policy accept;
{% fw4.includes('chain-prepend', 'mangle_forward') %}
{% for (let rule in fw4.rules("mangle_forward")): %}
		{%+ include("rule.uc", { fw4, zone: null, rule }) %}
{% endfor %}
{% for (let zone in fw4.zones()): %}
{%  if (zone.mtu_fix): %}
{%   for (let rule in zone.match_rules): %}
		{%+ include("zone-mssfix.uc", { fw4, zone, rule, egress: false }) %}
{%   endfor %}
{%  endif %}
{% endfor %}
{% fw4.includes('chain-append', 'mangle_forward') %}
	}
{% fw4.includes('table-append') %}
}
{% fw4.includes('ruleset-append') %}
{% fw4.warn_unused_includes() -%}
