{%+ if (rule.family): -%}
	meta nfproto {{ fw4.nfproto(rule.family) }} {%+ endif -%}
{%+ include("zone-match.uc", { fw4, egress, rule }) -%}
{%+ if (zone.log_limit): -%}
	limit name "{{ fw4.zone_symbol(zone) }}.log_limit" {%+ endif -%}
log prefix "{{ verdict }} {{ zone.name }} {{ egress ? "out" : "in" }}: "
