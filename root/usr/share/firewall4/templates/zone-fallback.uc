{%+ if (rule.family): -%}
	meta nfproto {{ fw4.nfproto(rule.family) }} {%+ endif -%}
{%+ include("zone-match.uc", { egress: false, rule }) -%}
{{ (zone.input == "accept") ? "accept" : "drop" }}
