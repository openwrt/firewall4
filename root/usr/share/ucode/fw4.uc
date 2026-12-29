const fs = require("fs");
const uci = require("uci");
const ubus = require("ubus");

const STATEFILE = "/var/run/fw4.state";
const RULESETFILE = "/var/run/fw4.ruleset";
const SETSFILE = "/var/run/fw4.sets";

const PARSE_LIST   = 0x01;
const FLATTEN_LIST = 0x02;
const NO_INVERT    = 0x04;
const UNSUPPORTED  = 0x08;
const REQUIRED     = 0x10;
const DEPRECATED   = 0x20;
const LITERAL_LIST = 0x40; /* with PARSE_LIST: a scalar value is one element, do not split it at whitespace */
const NARROWING    = 0x80; /* with UNSUPPORTED: the section matches more traffic without it */

const ipv4_icmptypes = {
	"any": [ 0xFF, 0, 0xFF ],
	"echo-reply": [ 0, 0, 0xFF ],
	"pong": [ 0, 0, 0xFF ], /* Alias */

	"destination-unreachable": [ 3, 0, 0xFF ],
	"network-unreachable": [ 3, 0, 0 ],
	"host-unreachable": [ 3, 1, 1 ],
	"protocol-unreachable": [ 3, 2, 2 ],
	"port-unreachable": [ 3, 3, 3 ],
	"fragmentation-needed": [ 3, 4, 4 ],
	"source-route-failed": [ 3, 5, 5 ],
	"network-unknown": [ 3, 6, 6 ],
	"host-unknown": [ 3, 7, 7 ],
	"network-prohibited": [ 3, 9, 9 ],
	"host-prohibited": [ 3, 10, 10 ],
	"TOS-network-unreachable": [ 3, 11, 11 ],
	"TOS-host-unreachable": [ 3, 12, 12 ],
	"communication-prohibited": [ 3, 13, 13 ],
	"host-precedence-violation": [ 3, 14, 14 ],
	"precedence-cutoff": [ 3, 15, 15 ],

	"source-quench": [ 4, 0, 0xFF ],

	"redirect": [ 5, 0, 0xFF ],
	"network-redirect": [ 5, 0, 0 ],
	"host-redirect": [ 5, 1, 1 ],
	"TOS-network-redirect": [ 5, 2, 2 ],
	"TOS-host-redirect": [ 5, 3, 3 ],

	"echo-request": [ 8, 0, 0xFF ],
	"ping": [ 8, 0, 0xFF ], /* Alias */

	"router-advertisement": [ 9, 0, 0xFF ],

	"router-solicitation": [ 10, 0, 0xFF ],

	"time-exceeded": [ 11, 0, 0xFF ],
	"ttl-exceeded": [ 11, 0, 0xFF ], /* Alias */
	"ttl-zero-during-transit": [ 11, 0, 0 ],
	"ttl-zero-during-reassembly": [ 11, 1, 1 ],

	"parameter-problem": [ 12, 0, 0xFF ],
	"ip-header-bad": [ 12, 0, 0 ],
	"required-option-missing": [ 12, 1, 1 ],

	"timestamp-request": [ 13, 0, 0xFF ],

	"timestamp-reply": [ 14, 0, 0xFF ],

	"address-mask-request": [ 17, 0, 0xFF ],

	"address-mask-reply": [ 18, 0, 0xFF ]
};

const ipv6_icmptypes = {
	/* "name": [ type-code, code-min, code-max ] */
	"destination-unreachable": [ 1, 0, 0xFF ],
	"no-route": [ 1, 0, 0 ],
	"communication-prohibited": [ 1, 1, 1 ],
	"address-unreachable": [ 1, 3, 3 ],
	"port-unreachable": [ 1, 4, 4 ],

	"packet-too-big": [ 2, 0, 0xFF ],

	"time-exceeded": [ 3, 0, 0xFF ],
	"ttl-exceeded": [ 3, 0, 0xFF ], /* Alias */
	"ttl-zero-during-transit": [ 3, 0, 0 ],
	"ttl-zero-during-reassembly": [ 3, 1, 1 ],

	"parameter-problem": [ 4, 0, 0xFF ],
	"bad-header": [ 4, 0, 0 ],
	"unknown-header-type": [ 4, 1, 1 ],
	"unknown-option": [ 4, 2, 2 ],

	"echo-request": [ 128, 0, 0xFF ],
	"ping": [ 128, 0, 0xFF ], /* Alias */

	"echo-reply": [ 129, 0, 0xFF ],
	"pong": [ 129, 0, 0xFF ], /* Alias */

	/* only code zero (0) */
	"multicast-listener-query": [ 130, 0, 0xFF ],
	"multicast-listener-report": [ 131, 0, 0xFF ],
	"multicast-listener-done": [ 132, 0, 0xFF ],

	"router-solicitation": [ 133, 0, 0xFF ],

	"router-advertisement": [ 134, 0, 0xFF ],

	"neighbour-solicitation": [ 135, 0, 0xFF ],
	"neighbor-solicitation": [ 135, 0, 0xFF ], /* Alias */

	"neighbour-advertisement": [ 136, 0, 0xFF ],
	"neighbor-advertisement": [ 136, 0, 0xFF ], /* Alias */

	"redirect": [ 137, 0, 0xFF ],

	/* codes 0, 1, 255 */
	"router-renumbering": [ 138, 0, 0xFF ],

	/* codes 0, 1, 2 */
	"node-info-query": [ 139, 0, 0xFF ],
	/* codes 0, 1, 2 */
	"node-info-response": [ 140, 0, 0xFF ],

	"inverse-neighbour-discovery-solicitation-message": [ 141, 0, 0xFF ],
	"inverse-neighbor-discovery-solicitation-message": [ 141, 0, 0xFF ], /* Alias */

	"inverse-neighbour-discovery-advertisement-message": [ 142, 0, 0xFF ],
	"inverse-neighbor-discovery-advertisement-message": [ 142, 0, 0xFF ], /* Alias */

	"v2-multicast-listener-report": [ 143, 0, 0xFF ],

	"home-agent-address-discovery-request-message": [ 144, 0, 0xFF ],
	"home-agent-address-discovery-reply-message": [ 145, 0, 0xFF ],

	"mobile-prefix-solicitation": [ 146, 0, 0xFF ],
	"mobile-prefix-advertisement": [ 147, 0, 0xFF ],

	/* SEND */
	"certification-path-solicitation-message": [ 148, 0, 0xFF ],
	"certification-path-advertisement-message": [ 149, 0, 0xFF ],

	"seamoby-protocol-message": [ 150, 0, 0xFF ],

	/* IPv6 multicast: FF02:0:0:0:0:0:0:6A, no code fields */
	"multicast-router-advertisement": [ 151, 0, 0xFF ],
	"multicast-router-solicitation": [ 152, 0, 0xFF ],
	"multicast-router-termination": [ 153, 0, 0xFF ],

	/* codes 0-5, 6-255 */
	"fmipv6-message": [ 154, 0, 0xFF ],

	"rpl-control-message": [ 155, 0, 0xFF ],

	"ilnpv6-locator-update-message": [ 156, 0, 0xFF ],

	/* codes 0-4, 5-15 */
	"duplicate-address-request": [ 157, 0, 0xFF ],
	/* codes 0-4, 5-15 */
	"duplicate-address-confirmation": [ 158, 0, 0xFF ],

	/* Multicast Protocol for Low-Power */
	"mpl-control-message": [ 159, 0, 0xFF ],

	/* codes 0, 1-255 */
	"extended-echo-request": [ 160, 0, 0xFF ],
	"extended-ping": [ 160, 0, 0xFF ],  /* Alias */

	/* codes 0-4, 5-255 */
	"extended-echo-reply": [ 161, 0, 0xFF ],
	"extended-pong": [ 161, 0, 0xFF ]  /* Alias */
};

const dscp_classes = {
	"CS0": 0x00,
	"CS1": 0x08,
	"CS2": 0x10,
	"CS3": 0x18,
	"CS4": 0x20,
	"CS5": 0x28,
	"CS6": 0x30,
	"CS7": 0x38,
	"BE": 0x00,
	"LE": 0x01,
	"AF11": 0x0a,
	"AF12": 0x0c,
	"AF13": 0x0e,
	"AF21": 0x12,
	"AF22": 0x14,
	"AF23": 0x16,
	"AF31": 0x1a,
	"AF32": 0x1c,
	"AF33": 0x1e,
	"AF41": 0x22,
	"AF42": 0x24,
	"AF43": 0x26,
	"EF": 0x2e
};

function to_mask(bits, v6) {
	let m = [], n = false;

	if (bits < 0) {
		n = true;
		bits = -bits;
	}

	if (bits > (v6 ? 128 : 32))
		return null;

	for (let i = 0; i < (v6 ? 16 : 4); i++) {
		let b = (bits < 8) ? bits : 8;
		m[i] = (n ? ~(0xff << (8 - b)) : (0xff << (8 - b))) & 0xff;
		bits -= b;
	}

	return arrtoip(m);
}

function to_bits(mask) {
	let a = iptoarr(mask);

	if (!a)
		return null;

	let bits = 0;

	for (let i = 0, z = false; i < length(a); i++) {
		z ||= !a[i];

		while (!z && (a[i] & 0x80)) {
			a[i] = (a[i] << 1) & 0xff;
			bits++;
		}

		if (a[i])
			return null;
	}

	return bits;
}

function apply_mask(addr, mask) {
	let a = iptoarr(addr);

	if (!a)
		return null;

	if (type(mask) == "int") {
		for (let i = 0; i < length(a); i++) {
			let b = (mask < 8) ? mask : 8;
			a[i] &= (0xff << (8 - b)) & 0xff;
			mask -= b;
		}
	}
	else {
		let m = iptoarr(mask);

		if (!m || length(a) != length(m))
			return null;

		for (let i = 0; i < length(a); i++)
			a[i] &= m[i];
	}

	return arrtoip(a);
}

function to_array(x) {
	if (type(x) == "array")
		return x;

	if (x == null)
		return [];

	if (type(x) == "object")
		return [ x ];

	x = trim("" + x);

	return (x == "") ? [] : split(x, /[ \t]+/);
}

function filter_pos(x) {
	let rv = filter(x, e => !e.invert);
	return length(rv) ? rv : null;
}

function filter_neg(x) {
	let rv = filter(x, e => e.invert);
	return length(rv) ? rv : null;
}

function null_if_empty(x) {
	return length(x) ? x : null;
}

function subnets_split_af(x) {
	let rv = {};

	for (let ag in to_array(x)) {
		for (let a in filter(ag.addrs, a => (a.family == 4)))
			push(rv[0] ||= [], { ...a, invert: ag.invert });

		for (let a in filter(ag.addrs, a => (a.family == 6)))
			push(rv[1] ||= [], { ...a, invert: ag.invert });
	}

	if (rv[0] || rv[1])
		rv.family = (!rv[0] ^ !rv[1]) ? (rv[0] ? 4 : 6) : 0;

	return rv;
}

/* a network without an address (of the family), such as one that is down,
 * matches nothing */
function matches_nothing(x, family) {
	let wanted = filter(to_array(x), a => !a.invert);
	let networks = filter(wanted, a => !length(a.addrs) || a.addrs[0].host);

	return length(networks) > 0 &&
		!length(filter(wanted, a => length(filter(a.addrs, addr => !family || addr.family == family))));
}

/* one address, or that of a host with the length of its prefix */
function is_host(a) {
	return !a.range && (a.host || a.bits == ((a.family == 6) ? 128 : 32) || a.addr != apply_mask(a.addr, a.bits));
}

function subnets_group_by_masking(x) {
	let groups = [], plain = [], nc = [], invert_plain = [], invert_masked = [];

	for (let a in to_array(x)) {
		if (a.bits == -1 && !a.invert)
			push(nc, a);
		else if (!a.invert)
			push(plain, a);
		else if (a.bits == -1)
			push(invert_masked, a);
		else
			push(invert_plain, a);
	}

	for (let a in nc)
		push(groups, [ null, null_if_empty(invert_plain), [ a, ...invert_masked ] ]);

	if (length(plain)) {
		push(groups, [
			plain,
			null_if_empty(invert_plain),
			null_if_empty(invert_masked)
		]);
	}
	else if (!length(groups)) {
		push(groups, [
			null,
			null_if_empty(invert_plain),
			null_if_empty(invert_masked)
		]);
	}

	return groups;
}

function ensure_tcpudp(x) {
	let ported = filter(x, p => (p.name == "tcp" || p.name == "udp")),
	    rest = filter(x, p => (!p.any && p.name != "tcp" && p.name != "udp")),
	    any = filter(x, p => p.any);

	if (length(any) && (length(ported) || !length(rest))) {
		splice(x, 0);
		push(x, ...rest, { name: "tcp" }, { name: "udp" });
		return true;
	}

	return length(ported) > 0;
}

/* RFC 6296 maps one prefix to one prefix of the same length */
function npt_prefixes_valid(internal, external) {
	let i = internal?.addrs, e = external?.addrs;

	if (length(i) != 1 || length(e) != 1)
		return false;

	i = i[0];
	e = e[0];

	return !i.invert && !i.range && !e.range && i.bits >= 0 &&
		i.family == e.family && i.bits == e.bits;
}

/* the matches of a zone for one rule each, without the devices that a wildcard
 * covers as well, as these would get the rule twice */
function zone_matches(zone) {
	let covered = (dev) => length(filter(zone.match_rules, m => {
		let pattern = m.devices_pos?.[0];

		return dev != pattern && substr(pattern, -1) == "*" && index(dev, rtrim(pattern, "*")) == 0;
	}));

	return filter(map(zone.match_rules, m => ({
		...m, devices_pos: m.devices_pos ? filter(m.devices_pos, dev => !covered(dev)) : null
	})), m => !m.devices_pos || length(m.devices_pos));
}

let is_family = (x, v) => (!x.family || x.family == v);
let family_is_ipv4 = (x) => (!x.family || x.family == 4);
let family_is_ipv6 = (x) => (!x.family || x.family == 6);

function infer_family(f, objects) {
	let res = f;
	let by = null;

	for (let i = 0; i < length(objects); i += 2) {
		let objs = to_array(objects[i]),
		    desc = objects[i + 1];

		for (let obj in objs) {
			if (!obj || !obj.family || obj.family == res)
				continue;

			if (!res) {
				res = obj.family;
				by = desc;
				continue;
			}

			return by
				? `references IPv${obj.family} only ${desc} but is restricted to IPv${res} by ${by}`
				: `is restricted to IPv${res} but referenced ${desc} is IPv${obj.family} only`;
		}
	}

	return res;
}

function map_setmatch(set, match, proto) {
	if (!set || (('inet_service' in set.types) && proto != 'tcp' && proto != 'udp'))
		return null;

	let fields = [];

	for (let i, t in set.types) {
		let dir = ((match.dir?.[i] || set.directions[i] || 'src') == 'src' ? 's' : 'd');

		switch (t) {
		case 'ipv4_addr':
			fields[i] = `ip ${dir}addr`;
			break;

		case 'ipv6_addr':
			fields[i] = `ip6 ${dir}addr`;
			break;

		case 'ether_addr':
			if (dir != 's')
				return NaN;

			fields[i] = 'ether saddr';
			break;

		case 'inet_service':
			fields[i] = `${proto} ${dir}port`;
			break;
		}
	}

	return fields;
}

const IFNAMSIZ = 16;
const wds_port_re = /^(.+)\.sta[0-9]+$/;
const vlan_types = [ "VLAN", "8021q", "8021ad" ];
const wireless_uevent_re = /(^|\n)DEVTYPE=wlan(\n|$)/;
const flowtable_devices_re = /\n\t\tdevices = \{ ([^\n]*) \};\n/;

function device_is_wireless(devname) {
	let uevent = fs.readfile(`/sys/class/net/${devname}/uevent`);

	return uevent != null && match(uevent, wireless_uevent_re) != null;
}

/* hostapd creates the port of a 4-address station as <bss>.sta<aid> when
   the station associates, after the ruleset was written. A hook with the
   name prefix binds the port when it registers, so it does not wait for
   the next reload. Every wireless member gets the prefix, because a reload
   at boot runs before the first station associates. Name prefixes in a
   flowtable need Linux 6.17; an older kernel refuses them, so it keeps
   the port names. */
function resolve_offload_port(devname, use_prefix) {
	if (!use_prefix)
		return [ devname ];

	let m = match(devname, wds_port_re);

	if (m)
		return [ `${m[1]}.sta*` ];

	/* A port name needs the prefix and at least one digit within
	   IFNAMSIZ - 1 characters, and the kernel keeps the prefix in a buffer
	   of IFNAMSIZ. A longer member cannot have a WDS port. */
	if (!device_is_wireless(devname) || length(devname) + length(".sta0") >= IFNAMSIZ)
		return [ devname ];

	return [ devname, `${devname}.sta*` ];
}

function resolve_lower_devices(devstatus, devname, use_prefix, seen) {
	seen ??= {};

	// a bridge can be configured with a VLAN of itself as a port
	if (seen[devname])
		return [];

	seen[devname] = true;

	let dir = fs.opendir(`/sys/class/net/${devname}`);
	let devs = [];

	if (dir) {
		let devtype = devstatus[devname]?.devtype ??
			match(fs.readfile(`/sys/class/net/${devname}/uevent`), /DEVTYPE=([^\n]+)/)?.[1];

		switch (devtype) {
		case 'vlan':
		case 'bridge':
			let lower = [];
			let e;

			while ((e = dir.read()) != null)
				if (index(e, "lower_") === 0)
					push(lower, substr(e, 6));

			for (let port in lower)
				push(devs, ...resolve_lower_devices(devstatus, port, use_prefix, seen));

			// a configured port that is absent: its hook binds when
			// the device registers
			for (let port in use_prefix ? to_array(devstatus[devname]?.["bridge-members"]) : []) {
				if (port in lower)
					continue;

				// the hook of a VLAN port is that of the device below
				while (devstatus[port]?.type in vlan_types && match(port, /\./))
					port = replace(port, /\.[^.]*$/, "");

				push(devs, ...(devstatus[port]?.present
					? resolve_lower_devices(devstatus, port, use_prefix, seen)
					: [ port ]));
			}

			break;

		default:
			push(devs, ...resolve_offload_port(devname, use_prefix));

			break;
		}

		dir.close();
	}

	return devs;
}

/* hostapd creates VLAN interfaces for the stations of a BSS. The vlan_file
   names them: a numbered entry in full, the wildcard entry with a # that
   hostapd replaces with a number. Without any entry, dynamic_vlan and
   per_sta_vif use <bss>.#. */
function station_vlan_names(bss, config) {
	let file = config.vlan_file ? fs.readfile(config.vlan_file) : null;
	let names = [], wildcard;

	for (let line in split(file ?? "", "\n")) {
		let m = match(line, /^(\*|[0-9]+[ \t])[ \t]*([^ \t]+)/);

		if (m?.[1] == "*")
			wildcard = m[2];
		else if (m)
			push(names, m[2]);
	}

	if (!length(names) && (+config.dynamic_vlan > 0 || config.per_sta_vif))
		wildcard ??= `${bss}.#`;

	return wildcard ? [ ...names, replace(wildcard, /#.*$/, "*") ] : names;
}

/* netifd sets up a wireless interface after the ruleset was written when its
   radio comes up late, and hostapd creates a BSS only once the DFS channel
   check of its radio is done. The kernel binds the hook of a listed name
   when the device registers, so list each wireless interface and wifi-vlan
   of a zone network by the name netifd gave it, present or not. */
function resolve_wireless_ports(wireless, networks) {
	let ports = [];

	for (let radio, rstatus in wireless) {
		for (let iface in (type(rstatus?.interfaces) == "array") ? rstatus.interfaces : []) {
			let vlans = (type(iface?.vlans) == "array") ? iface.vlans : [];

			for (let ifc in [ iface, ...vlans ]) {
				let name = ifc?.ifname;

				if (type(name) != "string" || length(name) >= IFNAMSIZ ||
				    !length(filter(to_array(ifc.config?.network), n => n in networks)))
					continue;

				push(ports, name);

				if (ifc !== iface || ifc.config?.mode != "ap")
					continue;

				for (let port in [ `${name}.sta*`, ...station_vlan_names(name, ifc.config) ])
					if (port != "*" && length(port) < IFNAMSIZ)
						push(ports, port);
			}
		}
	}

	return ports;
}

/* The kernel compares the hook names of a flowtable over the length of the
   shorter one, so it refuses the whole list when a name or a prefix starts
   with another listed prefix. Keep the prefix that covers it. */
function drop_covered_devices(devices) {
	let prefixes = map(filter(devices, d => substr(d, -1) == "*"),
		d => substr(d, 0, -1));

	return filter(devices, d =>
		!length(filter(prefixes, p => d != `${p}*` && index(d, p) === 0)));
}

function nft_json_command(...args) {
	let cmd = [ "/usr/sbin/nft", "--terse", "--json", ...args ];
	let nft = fs.popen(join(" ", cmd), "r");
	let info;

	if (nft) {
		try {
			info = filter(json(nft.read("all"))?.nftables,
				item => (type(item) == "object" && !item.metainfo));
		}
		catch (e) {
			warn(`Unable to parse nftables JSON output: ${e}\n`);
		}

		nft.close();
	}
	else {
		warn(`Unable to popen() ${cmd}: ${fs.error()}\n`);
	}

	return info || [];
}

function nft_try_hw_offload(devices) {
	let nft_test = `
		add table inet fw4-hw-offload-test;
		add flowtable inet fw4-hw-offload-test ft {
			hook ingress priority 0;
			devices = { "${join('", "', devices)}" };
			flags offload;
		}
	`;

	let rc = system(`/usr/sbin/nft -c '${replace(nft_test, "'", "'\\''")}' 2>/dev/null`);

	return (rc == 0);
}


return {
	read_kernel_version: function() {
		let fd = fs.open("/proc/version", "r"),
		    v = 0;

		if (fd) {
		    let m = match(fd.read("line"), /^Linux version ([0-9]+)\.([0-9]+)(\.([0-9]+))?/);

		    v = m ? (+m[1] << 24) | (+m[2] << 16) | (+m[4]) : 0;
		    fd.close();
		}

		return v;
	},

	resolve_offload_devices: function() {
		if (!this.default_option("flow_offloading"))
			return [];

		let devstatus = null;
		let wireless = null;
		let devices = [];
		let use_prefix = (this.kernel >= 0x06110000);
		let bus = ubus.connect();

		if (bus) {
			devstatus = bus.call("network.device", "status") || {};

			// that list has no absent device, so ask for the absent
			// ports and the devices below them by name
			for (let status in use_prefix ? values(devstatus) : [])
				for (let port in to_array(status["bridge-members"]))
					while (!devstatus[port]) {
						devstatus[port] = bus.call("network.device", "status", { name: port }) || {};
						port = replace(port, /\.[^.]*$/, "");
					}

			if (use_prefix)
				wireless = bus.call("network.wireless", "status");

			bus.disconnect();
		}

		// the zone devices with the devices below them, and the layer 3
		// device of each zone network, such as a WireGuard interface
		let related = [];

		for (let zone in this.zones())
			push(related, ...zone.related_physdevs, ...zone.related_l3devs);

		for (let device in uniq(related))
			push(devices, ...resolve_lower_devices(devstatus, device, use_prefix));

		// devices a zone names directly, such as a bridge of a container
		// runtime; a wildcard becomes a name prefix, which needs Linux 6.17
		for (let zone in this.zones())
			for (let device in to_array(zone.device))
				if (!device.invert && device.device != '+')
					push(devices, ...(!device.wildcard
						? resolve_lower_devices(devstatus, device.device, use_prefix)
						: use_prefix ? [ device.device ] : []));

		// the wireless interfaces of the zone networks by name, which a
		// hook binds when they appear; listing an absent name needs Linux 6.16
		if (wireless) {
			let networks = {};

			for (let zone in this.zones()) {
				for (let e in zone.network)
					if (!e.invert)
						networks[e.device] = true;

				// a zone can name the device of a network instead
				for (let d in to_array(zone.device)) {
					if (d.invert || d.device == '+')
						continue;

					let stem = d.wildcard ? substr(d.device, 0, -1) : null;

					for (let name, net in this.state.networks)
						for (let dev in [ net.physdev, net.device ])
							if (dev != null && (stem != null ? index(dev, stem) === 0 : dev == d.device))
								networks[name] = true;
				}
			}

			push(devices, ...resolve_wireless_ports(wireless, networks));
		}

		devices = drop_covered_devices(sort(uniq(devices)));

		// the same devices serve a hardware flowtable: the software path
		// takes the flows the hardware does not
		if (this.default_option("flow_offloading_hw") &&
		    length(devices) && !nft_try_hw_offload(devices)) {
			this.warn('Hardware flow offloading unavailable, falling back to software offloading');
			this.state.defaults.flow_offloading_hw = false;
		}

		return devices;
	},

	check_set_types: function() {
		let sets = {};

		for (let item in nft_json_command("list", "sets", "inet"))
			if (item.set?.table == "fw4")
				sets[item.set.name] = (type(item.set.type) == "array") ? item.set.type : [ item.set.type ];

		return sets;
	},

	// The loaded sets that nft refuses to declare as the configuration has
	// them now. A flush of the table keeps the sets, and those keep their
	// type, their flags and whether they count. nft adds the flag "dynamic"
	// to a set that a rule fills, which only gets in the way if such a set
	// was loaded with a size and without that flag.
	changed_sets: function() {
		let describe = (types, flags, counters) =>
			join(" ", [ ...to_array(types), "/", ...sort(filter(to_array(flags), f => f != "dynamic")), counters ? "counter" : "" ]);
		let sets = {}, names = [];

		if (!length(this.ipsets()))
			return names;

		for (let set in this.ipsets())
			sets[set.name] = set;

		for (let item in nft_json_command("list", "sets", "inet")) {
			let set = item.set;
			let config = (set?.table == "fw4") ? sets[set.name] : null;

			if (!config)
				continue;

			// nft refuses an entry within one that is loaded already, unless
			// it merges them, which it only does for a single field
			let clashes = config.interval && length(config.types) > 1 && (config.loadfile || length(config.entries));

			if (clashes ||
			    describe(config.types, config.flags, config.counters) != describe(set.type, set.flags, length(filter(set.stmt, s => exists(s, "counter")))) ||
			    (set.size && !("dynamic" in set.flags) && this.is_filled_by_rule(set.name)))
				push(names, set.name);
		}

		return names;
	},

	loaded_flowtables: function() {
		let names = [];

		for (let item in nft_json_command("list", "flowtables", "inet"))
			if (item.flowtable?.table == "fw4")
				push(names, item.flowtable.name);

		return names;
	},

	// Whether a reload does anything that the rendered ruleset does not
	// show: let nft include a file or run a script. A file below
	// /etc/nftables.d that holds nothing but comments, like the one that
	// comes with this package, includes nothing.
	has_includes: function() {
		if (length(this.state.includes))
			return true;

		for (let path in fs.glob("/etc/nftables.d/*.nft"))
			for (let line in split(fs.readfile(path) ?? "?", "\n"))
				if (!match(line, /^[ \t]*(#|$)/))
					return true;

		return false;
	},

	// Describe what a reload hands to nft. Returns null if the rendered
	// ruleset does not tell that. The devices of the flowtable are left
	// out, flowtable_update() compares them with the ones it has.
	describe_ruleset: function(ruleset) {
		if (this.has_includes())
			return null;

		// these lines depend on the flowtables and sets being loaded, not on
		// what gets loaded
		let desc = replace(this.replace_flowtable_deletes(ruleset, ""), /delete set inet fw4 [^ \n]+\n/g, "");

		return this.strip_flowtable_devices(desc);
	},

	strip_flowtable_devices: function(ruleset) {
		return replace(ruleset, flowtable_devices_re, "\n");
	},

	// Leave the flowtables from include files loaded, and put "statement"
	// in place of the one that deletes "ft", unless it is null.
	replace_flowtable_deletes: function(ruleset, statement) {
		return replace(ruleset, /delete flowtable inet fw4 ([^ \n]+)\n/g,
			(line, name) => (name == "ft") ? statement ?? line : "");
	},

	// The devices to drop from and to add to the loaded flowtable so that
	// it holds the ones in the rendered ruleset, and the flags it was
	// loaded with. It takes both in place, which keeps the flows it holds.
	// A flowtable that is not loaded is left to a reload. "keep" tells
	// whether the rendered ruleset can be loaded onto the flowtable, which
	// cannot change its hardware offload flag.
	flowtable_update: function(ruleset) {
		let names = (list) => list ? map(split(list, ", "), d => trim(d, '"')) : [];
		let devices = names(match(ruleset, flowtable_devices_re)?.[1]);
		let none = { removed: [], added: [] };

		if (!length(devices))
			return none;

		let nft = fs.popen("/usr/sbin/nft list flowtable inet fw4 ft 2>/dev/null", "r");

		if (!nft)
			return none;

		let ft = nft.read("all");

		nft.close();

		if (!match(ft, /\n\tflowtable ft \{\n/))
			return none;

		let loaded = names(match(ft, /devices = \{ ([^}]*) \}/)?.[1]);
		let offload = !!match(ft, /\n\t\tflags [^\n]*offload/);

		return {
			removed: filter(loaded, d => !(d in devices)),
			added: filter(devices, d => !(d in loaded)),
			counter: !!match(ft, /\n\t\tcounter\n/),
			offload,
			keep: offload == !!match(ruleset, /\n\t\tflags offload;\n/)
		};
	},

	// The names of the sets that the ruleset fills. Sets without entries
	// are filled while the ruleset is loaded, by rules or other programs.
	static_sets: function() {
		let names = "";

		for (let set in this.ipsets())
			if (length(set.entries) || set.loadfile)
				names += `${set.name}\n`;

		return names;
	},

	// Keep the description of the ruleset that gets loaded, and the names
	// of the sets whose elements sbin/fw4 is to list with the table
	save_ruleset: function(ruleset) {
		let files = {
			[RULESETFILE]: this.describe_ruleset(ruleset) ?? "",
			[SETSFILE]: this.static_sets()
		};

		for (let path, content in files) {
			let fd = fs.open(path, "w");

			if (fd) {
				fd.write(content);
				fd.close();
			}
			else {
				warn(`Unable to write '${path}': ${fs.error()}\n`);
			}
		}
	},

	is_loaded_ruleset: function(ruleset) {
		let desc = this.describe_ruleset(ruleset);

		return (desc != null && desc == fs.readfile(RULESETFILE) &&
		        this.static_sets() == (fs.readfile(SETSFILE) ?? ""));
	},

	read_state: function() {
		let fd = fs.open(STATEFILE, "r");
		let state = null;

		if (fd) {
			try {
				state = json(fd.read("all"));
			}
			catch (e) {
				warn(`Unable to parse '${STATEFILE}': ${e}\n`);
			}

			fd.close();
		}

		return state;
	},

	read_ubus: function() {
		let self = this,
		    ifaces, services,
		    rules = [], networks = {},
		    bus = ubus.connect();

		if (bus) {
			ifaces = bus.call("network.interface", "dump");
		    services = bus.call("service", "get_data", { "type": "firewall" });

		    bus.disconnect();
		}
		else {
			warn(`Unable to connect to ubus: ${ubus.error()}\n`);
		}


		//
		// Gather logical network information from ubus
		//

		if (type(ifaces?.interface) == "array") {
			for (let ifc in ifaces.interface) {
				let net = {
					up: ifc.up,
					device: ifc.l3_device ?? ifc.device,
					physdev: ifc.device,
					zone: ifc.data?.zone
				};

				if (type(ifc["ipv4-address"]) == "array") {
					for (let addr in ifc["ipv4-address"]) {
						push(net.ipaddrs ||= [], {
							family: 4,
							addr: addr.address,
							mask: to_mask(addr.mask, false),
							bits: addr.mask
						});
					}
				}

				if (type(ifc["ipv6-address"]) == "array") {
					for (let addr in ifc["ipv6-address"]) {
						push(net.ipaddrs ||= [], {
							family: 6,
							addr: addr.address,
							mask: to_mask(addr.mask, true),
							bits: addr.mask
						});
					}
				}

				if (type(ifc["ipv6-prefix-assignment"]) == "array") {
					for (let addr in ifc["ipv6-prefix-assignment"]) {
						if (addr["local-address"]) {
							push(net.ipaddrs ||= [], {
								family: 6,
								addr: addr["local-address"].address,
								mask: to_mask(addr["local-address"].mask, true),
								bits: addr["local-address"].mask
							});
						}
					}
				}

				if (type(ifc.data?.firewall) == "array") {
					let source = `ubus:${ifc.interface}[${ifc.proto}]`;
					let n = 0;

					for (let rulespec in ifc.data.firewall) {
						let device_scoped = (rulespec.type == 'rule' || rulespec.type == 'nat');
						let rule = { ...rulespec };

						if (rulespec.type != 'ipset' && rulespec.type != 'zone')
							rule.name = `${source} ${rulespec.type || 'rule'} ${n}`;

						// an empty device opts a rule or nat out of the interface pin
						if (device_scoped) {
							if (rule.device == "") {
								if (!rule.src && !(rulespec.type == 'rule' && rule.dest)) {
									this.warn_section(rule, "must reference a zone when opting out of device binding, ignoring section");
									n++;
									continue;
								}

								delete rule.device;
							}
							else if (rule.device == null)
								rule.device = ifc.l3_device ?? ifc.device;
						}

						if (rulespec.type == 'zone')
							rule[".source"] = source;

						push(rules, rule);

						n++;
					}
				}

				networks[ifc.interface] = net;
			}
		}


		//
		// Gather firewall rule definitions from ubus services
		//

		if (type(services) == "object") {
			for (let svcname, service in services) {
				if (type(service?.firewall) == "array") {
					let source = `ubus:${svcname}`;
					let n = 0;

					for (let rulespec in services[svcname].firewall) {
						let rule = { ...rulespec };

						if (rulespec.type == 'zone')
							rule[".source"] = source;
						else if (rulespec.type != 'ipset')
							rule.name = `${source} ${rulespec.type || 'rule'} ${n}`;

						push(rules, rule);

						n++;
					}
				}

				for (let svcinst, instance in service) {
					if (type(instance?.firewall) == "array") {
						let source = `ubus:${svcname}[${svcinst}]`;
						let n = 0;

						for (let rulespec in instance.firewall) {
							let rule = { ...rulespec };

							if (rulespec.type == 'zone')
								rule[".source"] = source;
							else if (rulespec.type != 'ipset')
								rule.name = `${source} ${rulespec.type || 'rule'} ${n}`;

							push(rules, rule);

							n++;
						}
					}
				}
			}
		}

		return {
			networks: networks,
			ubus_rules: rules
		};
	},

	load: function(use_statefile) {
		let self = this;

		this.state = use_statefile ? this.read_state() : null;

		this.cursor = uci.cursor();
		this.cursor.load("firewall");
		this.cursor.load("/usr/share/firewall4/helpers");

		if (!this.state)
			this.state = this.read_ubus();

		this.kernel = this.read_kernel_version();


		//
		// Read helper mapping
		//

		this.cursor.foreach("helpers", "helper", h => self.parse_helper(h));


		//
		// Read default policies
		//

		this.cursor.foreach("firewall", "defaults", d => self.parse_defaults(d));

		if (!this.state.defaults)
			this.parse_defaults({});


		//
		// Warn about ubus rule specs of unknown type
		//

		let known_types = [ "ipset", "zone", "rule", "forwarding", "redirect", "nat" ];

		for (let r in this.state.ubus_rules)
			if (r.type && !(r.type in known_types))
				this.warn_section(r, `specifies unknown type '${r.type}', ignoring section`);


		//
		// Build list of ipsets
		//

		if (!this.state.ipsets) {
			map(filter(this.state.ubus_rules, n => (n.type == "ipset")), s => self.parse_ipset(s));
			this.cursor.foreach("firewall", "ipset", s => self.parse_ipset(s));
		}


		//
		// Build list of logical zones
		//

		if (!this.state.zones) {
			map(filter(this.state.ubus_rules, z => (z.type == "zone")), z => self.parse_zone(z));
			this.cursor.foreach("firewall", "zone", z => self.parse_zone(z));
		}


		//
		// Build list of rules
		//

		map(filter(this.state.ubus_rules, r => (r.type == "rule")), r => self.parse_rule(r));
		this.cursor.foreach("firewall", "rule", r => self.parse_rule(r));


		//
		// Build list of forwardings
		//

		map(filter(this.state.ubus_rules, f => (f.type == "forwarding")), f => self.parse_forwarding(f));
		this.cursor.foreach("firewall", "forwarding", f => self.parse_forwarding(f));


		//
		// Build list of redirects
		//

		map(filter(this.state.ubus_rules, r => (r.type == "redirect")), r => self.parse_redirect(r));
		this.cursor.foreach("firewall", "redirect", r => self.parse_redirect(r));


		//
		// Build list of snats
		//

		map(filter(this.state.ubus_rules, n => (n.type == "nat")), n => self.parse_nat(n));
		this.cursor.foreach("firewall", "nat", n => self.parse_nat(n));


		//
		// Build list of includes
		//

		this.cursor.foreach("firewall", "include", i => self.parse_include(i));


		//
		// Discover automatic includes
		//

		if (this.default_option("auto_includes")) {
			for (let position in [ 'ruleset-pre', 'ruleset-post', 'table-pre', 'table-post', 'chain-pre', 'chain-post' ])
				for (let chain in (position in [ 'chain-pre', 'chain-post' ]) ? fs.lsdir(`/usr/share/nftables.d/${position}`) : [ null ])
					for (let path in fs.glob(`/usr/share/nftables.d/${position}${chain ? `/${chain}` : ''}/*.nft`))
						if (fs.access(path))
							this.parse_include({ type: 'nftables', position, chain, path });
		}


		if (use_statefile)
			this.write_state();
	},

	write_state: function() {
		let fd = fs.open(STATEFILE, "w");

		if (fd) {
			fd.write({
				zones: this.state.zones,
				ipsets: this.state.ipsets,
				networks: this.state.networks,
				ubus_rules: this.state.ubus_rules,
				includes: this.state.includes
			});

			fd.close();
		}
		else {
			warn(`Unable to write '${STATEFILE}': ${fs.error()}\n`);
		}
	},

	warn: function(fmt, ...args) {
		if (getenv("QUIET"))
			return;

		let msg = sprintf(fmt, ...args);

		if (getenv("TTY"))
			warn(`\033[33m${msg}\033[m\n`);
		else
			warn(`[!] ${msg}\n`);
	},

	get: function(sid, opt) {
		return this.cursor.get("firewall", sid, opt);
	},

	get_all: function(sid) {
		return this.cursor.get_all("firewall", sid);
	},

	parse_options: function(s, spec) {
		let rv = {};

		for (let key, val in spec) {
			let datatype = `parse_${val[0]}`,
			    defval = val[1],
			    flags = val[2] || 0,
			    parsefn = (flags & PARSE_LIST) ? "parse_list" : "parse_opt";

			let res = this[parsefn](s, key, datatype, defval, flags);

			if (res !== res)
				return false;

			if ((flags & NO_INVERT) && length(filter(to_array(res), r => r.invert))) {
				this.warn_section(s, `option '${key}' must not be negated`);
				return false;
			}

			if (res != null) {
				if (flags & DEPRECATED)
					this.warn_section(s, `option '${key}' is deprecated by fw4`);
				else if (flags & UNSUPPORTED) {
					this.warn_section(s, `option '${key}' is not supported by fw4`);

					if ((flags & NARROWING) && res !== "")
						rv.lacks_match = true;
				}
				else
					rv[key] = res;
			}
		}

		for (let opt in s) {
			if (index(opt, '.') != 0 && opt != 'type' && !exists(spec, opt)) {
				this.warn_section(s, `specifies unknown option '${opt}'`);
			}
		}

		return rv;
	},

	parse_subnet: function(subnet) {
		let parts = split(subnet, "/");
		let a, b, m, n;

		switch (length(parts)) {
		case 2:
			a = iptoarr(parts[0]);
			m = iptoarr(parts[1]);

			if (!a)
				return null;

			if (m) {
				if (length(a) != length(m))
					return null;

				b = to_bits(parts[1]);

				/* allow non-contiguous masks such as `::ffff:ffff:ffff:ffff` */
				if (b == null) {
					b = -1;

					for (let i, x in m)
						a[i] &= x;
				}

				m = arrtoip(m);
			}
			else {
				b = +parts[1];

				if (type(b) != "int")
					return null;

				m = to_mask(b, length(a) == 16);
				b = max(-1, b);

				/* the prefix is longer than the address */
				if (!m)
					return null;
			}

			return [{
				family: (length(a) == 16) ? 6 : 4,
				addr: arrtoip(a),
				mask: m,
				bits: b
			}];

		case 1:
			parts = split(parts[0], "-");

			switch (length(parts)) {
			case 2:
				a = iptoarr(parts[0]);
				b = iptoarr(parts[1]);

				if (a && b && length(a) == length(b)) {
					/* nft refuses the whole ruleset for a range that ends before it starts */
					for (let i, x in a) {
						if (x < b[i])
							break;

						if (x > b[i])
							return null;
					}

					return [{
						family: (length(a) == 16) ? 6 : 4,
						addr: arrtoip(a),
						addr2: arrtoip(b),
						range: true
					}];
				}

				break;

			case 1:
				a = iptoarr(parts[0]);

				if (a) {
					return [{
						family: (length(a) == 16) ? 6 : 4,
						addr: arrtoip(a),
						mask: to_mask(length(a) * 8, length(a) == 16),
						bits: length(a) * 8
					}];
				}

				n = this.state.networks[parts[0]];

				/* a rewrite to a network means the addresses of its interface */
				if (n)
					return map(n.ipaddrs ?? [], a => ({ ...a, host: true }));
			}
		}

		return null;
	},

	parse_enum: function(val, choices) {
		if (type(val) == "string") {
			val = lc(val);

			for (let i = 0; i < length(choices); i++)
				if (lc(substr(choices[i], 0, length(val))) == val)
					return choices[i];
		}

		return null;
	},

	section_id: function(sid) {
		let s = this.get_all(sid);

		if (!s)
			return null;

		if (s[".anonymous"]) {
			let c = 0;

			this.cursor.foreach("firewall", s[".type"], function(ss) {
				if (ss[".name"] == s[".name"])
					return false;

				c++;
			});

			return `@${s['.type']}[${c}]`;
		}

		return s[".name"];
	},

	warn_section: function(s, msg) {
		if (s[".name"]) {
			if (s.name)
				this.warn("Section %s (%s) %s", this.section_id(s[".name"]), s.name, msg);
			else
				this.warn("Section %s %s", this.section_id(s[".name"]), msg);
		}
		else {
			let src = s[".source"] ?? "ubus";

			if (s.name)
				this.warn("%s %s (%s) %s", src, s.type || "rule", s.name, msg);
			else
				this.warn("%s %s %s", src, s.type || "rule", msg);
		}
	},

	parse_policy: function(val) {
		return this.parse_enum(val, [
			"accept",
			"reject",
			"drop"
		]);
	},

	parse_bool: function(val) {
		if (val == "1" || val == "on" || val == "true" || val == "yes")
			return true;
		else if (val == "0" || val == "off" || val == "false" || val == "no")
			return false;
		else
			return null;
	},

	parse_family: function(val) {
		if (val == 'any' || val == 'all' || val == '*')
			return 0;
		else if (val == 'inet' || index(val, '4') > -1)
			return 4;
		else if (index(val, '6') > -1)
			return 6;

		return null;
	},

	parse_zone_ref: function(val) {
		if (val == null)
			return null;

		if (val == '*')
			return { any: true };

		for (let zone in this.state.zones) {
			if (zone.name == val) {
				return {
					any: false,
					zone: zone
				};
			}
		}

		return null;
	},

	parse_device: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		if (rv.val == '*')
			rv.any = true;
		else
			rv.device = rv.val;

		return rv;
	},

	parse_direction: function(val) {
		if (val == 'in' || val == 'ingress')
			return false;
		else if (val == 'out' || val == 'egress')
			return true;

		return null;
	},

	parse_setmatch: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		rv.val = trim(replace(rv.val, /^[^ \t]+/, function(m) {
			rv.name = m;
			return '';
		}));

		let dir = filter(split(rv.val, /[ \t,]+/), t => length(t));

		if (length(dir) > 3)
			return null;

		for (let i, t in dir) {
			if (t == "dst" || t == "dest")
				(rv.dir ||= [])[i] = "dst";
			else if (t == "src")
				(rv.dir ||= [])[i] = "src";
			else
				return null;
		}

		return length(rv.name) ? rv : null;
	},

	/* Resolve the `ipset` references of a rule or redirect section into a
	 * list of { set, match, dirs } tuples, multiple references are AND-ed
	 * by the templates. */
	resolve_setmatches: function(data, matches, protos) {
		let rv = [];

		for (let match in matches) {
			let set = filter(this.state.ipsets, s => (s.name == match.name))?.[0];

			if (!set) {
				this.warn_section(data, `references unknown set '${match.name}'`);
				return null;
			}

			if (('inet_service' in set.types) && (length(filter(protos, p => p.invert)) || !ensure_tcpudp(protos))) {
				this.warn_section(data, "references named set with port match but no UDP/TCP protocol, ignoring section");
				return null;
			}

			let dirs = [];

			for (let i, t in set.types) {
				push(dirs, match.dir?.[i] || set.directions[i] || 'src');

				/* a MAC address can only be matched as source */
				if (t == 'ether_addr' && dirs[i] != 'src') {
					this.warn_section(data, "destination MAC address matching not supported");
					return null;
				}
			}

			let same = filter(rv, e => (e.set == set && join(",", e.dirs) == join(",", dirs)));

			if (length(filter(same, e => (e.match.invert == match.invert)))) {
				this.warn_section(data, `references set '${match.name}' more than once, ignoring duplicate`);
				continue;
			}

			if (length(same)) {
				this.warn_section(data, `references set '${match.name}' both negated and non-negated, rule can never match`);
				return null;
			}

			push(rv, { set, match, dirs });
		}

		return rv;
	},

	parse_cthelper: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		let helper = filter(this.state.helpers, h => (h.name == rv.val))?.[0];

		return helper ? { ...rv, ...helper } : null;
	},

	parse_protocol: function(val) {
		let p = this.parse_invert(val);

		if (!p)
			return null;

		p.val = lc(p.val);

		switch (p.val) {
		case 'all':
		case 'any':
		case '*':
			p.any = true;
			break;

		case '1':
		case 'icmp':
			p.name = 'icmp';
			break;

		case '58':
		case 'icmpv6':
		case 'ipv6-icmp':
			p.name = 'ipv6-icmp';
			break;

		case 'tcpudp':
			return [
				{ invert: p.invert, name: 'tcp' },
				{ invert: p.invert, name: 'udp' }
			];

		case '6':
			p.name = 'tcp';
			break;

		case '17':
			p.name = 'udp';
			break;

		default:
			p.name = p.val;
		}

		return (p.any || length(p.name)) ? p : null;
	},

	parse_mac: function(val) {
		let macregex = /^([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})$/i;
		let rangeregex = /^([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})(-)([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})[:-]([0-9a-f]{1,2})$/i;

		let mac = this.parse_invert(val);
		let m = mac ? match(mac.val, macregex) : null;
		let mrange = mac ? match(mac.val,rangeregex) : null;

		if (!m && !mrange)
			return null;

		if (mrange && mrange[7] === '-') {
			let first = sprintf('%02x:%02x:%02x:%02x:%02x:%02x',
			                    hex(mrange[1]), hex(mrange[2]), hex(mrange[3]),
			                    hex(mrange[4]), hex(mrange[5]), hex(mrange[6]));
			let last = sprintf('%02x:%02x:%02x:%02x:%02x:%02x',
			                   hex(mrange[8]), hex(mrange[9]), hex(mrange[10]),
			                   hex(mrange[11]), hex(mrange[12]), hex(mrange[13]));

			/* nft refuses the whole ruleset for a range that ends before it starts */
			if (first > last)
				return null;

			mac.mac = `${first}-${last}`;
		} else if (m) {
			mac.mac = sprintf('%02x:%02x:%02x:%02x:%02x:%02x',
		                  hex(m[1]), hex(m[2]), hex(m[3]),
		                  hex(m[4]), hex(m[5]), hex(m[6]));
		}

		return mac;
	},

	parse_port: function(val) {
		let port = this.parse_invert(val);
		let m = port ? match(port.val, /^([0-9]{1,5})([-:]([0-9]{1,5}))?$/i) : null;

		if (!m)
			return null;

		if (m[3]) {
			let min_port = +m[1];
			let max_port = +m[3];

			if (min_port > max_port ||
			    min_port < 0 || max_port < 0 ||
			    min_port > 65535 || max_port > 65535)
				return null;

			port.min = min_port;
			port.max = max_port;
		}
		else {
			let pn = +m[1];

			if (pn != pn || pn < 0 || pn > 65535)
				return null;

			port.min = pn;
			port.max = pn;
		}

		return port;
	},

	parse_network: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		let nets = this.parse_subnet(rv.val);

		if (nets === null)
			return null;

		if (length(nets))
			rv.addrs = [ ...nets ];

		return rv;
	},

	parse_icmptype: function(val) {
		let rv = {};

		if (exists(ipv4_icmptypes, val)) {
			rv.family = 4;

			rv.type = ipv4_icmptypes[val][0];
			rv.code_min = ipv4_icmptypes[val][1];
			rv.code_max = ipv4_icmptypes[val][2];
		}

		if (exists(ipv6_icmptypes, val)) {
			rv.family = rv.family ? 0 : 6;

			rv.type6 = ipv6_icmptypes[val][0];
			rv.code6_min = ipv6_icmptypes[val][1];
			rv.code6_max = ipv6_icmptypes[val][2];
		}

		if (!exists(rv, "family")) {
			let m = match(val, /^([0-9]+)(\/([0-9]+))?$/);

			if (!m)
				return null;

			if (m[3]) {
				rv.type = +m[1];
				rv.code_min = +m[3];
				rv.code_max = rv.code_min;
			}
			else {
				rv.type = +m[1];
				rv.code_min = 0;
				rv.code_max = 0xFF;
			}

			if (rv.type > 0xFF || rv.code_min > 0xFF || rv.code_max > 0xFF)
				return null;

			rv.family = 0;

			rv.type6 = rv.type;
			rv.code6_min = rv.code_min;
			rv.code6_max = rv.code_max;
		}

		return rv;
	},

	parse_invert: function(val) {
		if (val == null)
			return null;

		let rv = { invert: false };

		rv.val = trim(replace(val, /^[ \t]*!/, () => (rv.invert = true, '')));

		return length(rv.val) ? rv : null;
	},

	parse_limit: function(val) {
		let rv = this.parse_invert(val);
		let m = rv ? match(rv.val, /^([0-9]+)(\/([a-z]+))?$/) : null;

		if (!m)
			return null;

		let n = +m[1];
		let u = m[3] ? this.parse_enum(m[3], [ "second", "minute", "hour", "day" ]) : "second";

		if (!u)
			return null;

		rv.rate = n;
		rv.unit = u;

		return rv;
	},

	parse_int: function(val) {
		let n = +val;

		return (n == n) ? n : null;
	},

	parse_date: function(val) {
		let d = match(val, /^([0-9]{4})(-([0-9]{1,2})(-([0-9]{1,2})(T([0-9:]+))?)?)?$/);

		if (d == null || d[1] < 1970 || d[1] > 2038 || d[3] > 12 || d[5] > 31)
			return null;

		let t = this.parse_time(d[7] ?? "0");

		if (t == null)
			return null;

		return {
			year:  +d[1],
			month: +d[3] || 1,
			day:   +d[5] || 1,
			...t
		};
	},

	parse_time: function(val) {
		let t = match(val, /^([0-9]{1,2})(:([0-9]{1,2})(:([0-9]{1,2}))?)?$/);

		if (t == null || t[1] > 23 || t[3] > 59 || t[5] > 59)
			return null;

		return {
			hour: +t[1],
			min:  +t[3],
			sec:  +t[5]
		};
	},

	parse_weekdays: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		for (let day in to_array(rv.val)) {
			day = this.parse_enum(day, [
				"Monday",
				"Tuesday",
				"Wednesday",
				"Thursday",
				"Friday",
				"Saturday",
				"Sunday"
			]);

			if (!day)
				return null;

			(rv.days ||= {})[day] = true;
		}

		rv.days = keys(rv.days);

		return rv.days ? rv : null;
	},

	parse_monthdays: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		for (let day in to_array(rv.val)) {
			day = +day;

			if (day != int(day) || day < 1 || day > 31)
				return null;

			(rv.days ||= [])[day] = true;
		}

		return rv.days ? rv : null;
	},

	parse_mark: function(val) {
		let rv = this.parse_invert(val);
		let m = rv ? match(rv.val, /^(0?x?[0-9a-f]+)(\/(0?x?[0-9a-f]+))?$/i) : null;

		if (!m)
			return null;

		let n = +m[1];

		if (n != n || n > 0xFFFFFFFF)
			return null;

		rv.mark = n;
		rv.mask = 0xFFFFFFFF;

		if (m[3]) {
			n = +m[3];

			if (n != n || n > 0xFFFFFFFF)
				return null;

			rv.mask = n;
		}

		return rv;
	},

	parse_dscp: function(val) {
		let rv = this.parse_invert(val);

		if (!rv)
			return null;

		rv.val = uc(rv.val);

		if (exists(dscp_classes, rv.val)) {
			rv.dscp = dscp_classes[rv.val];
		}
		else {
			let n = +rv.val;

			if (n != n || n < 0 || n > 0x3F)
				return null;

			rv.dscp = n;
		}

		return rv;
	},

	parse_target: function(val) {
		return this.parse_enum(val, [
			"accept",
			"reject",
			"drop",
			"notrack",
			"helper",
			"mark",
			"dscp",
			"dnat",
			"snat",
			"masquerade",
			"npt",
			"accept",
			"reject",
			"drop"
		]);
	},

	parse_reject_code: function(val) {
		return this.parse_enum(val, [
			"tcp-reset",
			"port-unreachable",
			"admin-prohibited",
			"host-unreachable",
			"no-route"
		]);
	},

	parse_reflection_source: function(val) {
		return this.parse_enum(val, [
			"internal",
			"external"
		]);
	},

	parse_ipsettype: function(val) {
		let m = match(val, /^(src|dst|dest)_(.+)$/);
		let t = this.parse_enum(m ? m[2] : val, [
			"ip",
			"port",
			"mac",
			"net",
			"set"
		]);

		return t ? [ (!m || m[1] == 'src') ? 'src' : 'dst', t ] : null;
	},

	/* whether a rule of an include file changes a set, which nft allows only for
	 * sets of single addresses */
	is_filled_by_rule: function(name) {
		/* "add @name { ip saddr }" or the older "set add ip saddr @name" */
		let action = "(add|update|delete)[ \t]+";
		let pattern = regexp(`(^|[^A-Za-z0-9_])(${action}|set[ \t]+${action}[^;\n]*)@${name}([^A-Za-z0-9_]|$)`);
		let paths = [];

		for (let dir in [ "/etc/nftables.d", "/usr/share/nftables.d/*", "/usr/share/nftables.d/*/*" ])
			push(paths, ...(fs.glob(`${dir}/*.nft`) ?? []));

		let self = this;

		this.cursor.foreach("firewall", "include", i => {
			if (self.parse_includetype(i.type) == "nftables" && self.parse_bool(i.enabled) !== false)
				push(paths, i.path);
		});

		return length(filter(paths, path => match(replace(fs.readfile(path) ?? "", /#[^\n]*/g, ""), pattern))) > 0;
	},

	/* whether an entry of a set stands for several addresses */
	is_interval_entry: function(val, types) {
		let values = split(val, /[ \t]+/);

		for (let i, t in types) {
			if (t == "port" || !match(values[i], /[\/-]/))
				continue;

			if (t == "mac") {
				if (match(this.parse_mac(values[i])?.mac, /-/))
					return true;

				continue;
			}

			let a = this.parse_subnet(values[i])?.[0];

			if (a && (a.range || a.bits != ((a.family == 6) ? 128 : 32)))
				return true;
		}

		return false;
	},

	parse_ipsetentry: function(val, set) {
		let values = split(val, /[ \t]+/);

		if (length(values) != length(set.types))
			return null;

		let rv = [];
		let ip, mac, port;

		if (!set.interval && this.is_interval_entry(val, set.fw4types)) {
			this.warn("Set '%s' takes single addresses only, a rule fills it or the firewall needs a reload", set.name);
			return null;
		}

		let format = (a, value) => {
			/* nft has no elements for non-contiguous masks */
			if (a.bits == -1)
				return null;

			if (a.range)
				return this.cidr(a);

			return ("net" in set.fw4types || (set.interval && index(value, "/") >= 0))
				? `${a.addr}/${a.bits}` : a.addr;
		};

		for (let i, t in set.types) {
			switch (t) {
			case 'ipv4_addr':
				ip = filter(this.parse_subnet(values[i]), a => (a.family == 4));

				switch (length(ip) ?? 0) {
				case 0: return null;
				case 1: break;
				default: this.warn("Set entry '%s' resolves to multiple addresses, using first one", values[i]);
				}

				rv[i] = format(ip[0], values[i]);

				if (rv[i] == null)
					return null;
				break;

			case 'ipv6_addr':
				ip = filter(this.parse_subnet(values[i]), a => (a.family == 6));

				switch (length(ip) ?? 0) {
				case 0: return null;
				case 1: break;
				case 2: this.warn("Set entry '%s' resolves to multiple addresses, using first one", values[i]);
				}

				rv[i] = format(ip[0], values[i]);

				if (rv[i] == null)
					return null;

				break;

			case 'ether_addr':
				mac = this.parse_mac(values[i]);

				if (!mac || mac.invert)
					return null;

				rv[i] = mac.mac;
				break;

			case 'inet_service':
				port = this.parse_port(values[i]);

				if (!port || port.invert || port.min != port.max)
					return null;

				rv[i] = port.min;
				break;

			default:
				rv[i] = values[i];
			}
		}

		return length(rv) ? rv : null;
	},

	parse_includetype: function(val) {
		return this.parse_enum(val, [
			"script",
			"nftables"
		]);
	},

	parse_includeposition: function(val) {
		return replace(this.parse_enum(val, [
			"ruleset-prepend",
			"ruleset-postpend",
			"ruleset-append",

			"table-prepend",
			"table-postpend",
			"table-append",

			"chain-prepend",
			"chain-postpend",
			"chain-append"
		]), "postpend", "append");
	},

	parse_identifier: function(val) {
		return match(val, /^[a-zA-Z_.][a-zA-Z0-9\/_.-]*$/)?.[0];
	},

	/* A zone name only becomes a part of chain names, so that it may start with
	 * a digit. The defines and limits, which begin with it, use zone_symbol(). */
	parse_zonename: function(val) {
		return match(val, /^[a-zA-Z0-9_.][a-zA-Z0-9\/_.-]*$/)?.[0];
	},

	zone_symbol: function(zone) {
		return replace(zone.name, /^[0-9]/, '_$&');
	},

	parse_string: function(val) {
		return "" + val;
	},

	parse_opt: function(s, opt, fn, defval, flags) {
		let val = s[opt];

		if (val === null) {
			if (flags & REQUIRED) {
				this.warn_section(s, `option '${opt}' is mandatory but not set`);
				return NaN;
			}

			val = defval;
		}

		if (type(val) == "array") {
			this.warn_section(s, `option '${opt}' must not be a list`);
			return NaN;
		}
		else if (val == null) {
			return null;
		}

		let res = this[fn](val);

		if (res === null) {
			this.warn_section(s, `option '${opt}' specifies invalid value '${val}'`);
			return NaN;
		}

		return res;
	},

	parse_list: function(s, opt, fn, defval, flags) {
		let val = s[opt];
		let rv = [];

		if (val == null) {
			if (flags & REQUIRED) {
				this.warn_section(s, `option '${opt}' is mandatory but not set`);
				return NaN;
			}

			val = defval;
		}

		if ((flags & LITERAL_LIST) && type(val) != "array")
			val = (val == null) ? [] : [ val ];

		for (val in to_array(val)) {
			let res = this[fn](val);

			if (res === null) {
				this.warn_section(s, `option '${opt}' specifies invalid value '${val}'`);
				return NaN;
			}

			if (flags & FLATTEN_LIST)
				push(rv, ...to_array(res));
			else
				push(rv, res);
		}

		return length(rv) ? rv : null;
	},

	quote: function(s, force) {
		if (force === true || !match(s, /^([0-9A-Fa-f:.\/-]+)( \. [0-9A-Fa-f:.\/-]+)*$/))
			return `"${replace(s, '"', "'")}"`;

		return s;
	},

	cidr: function(a) {
		if (a.range)
			return `${a.addr}-${a.addr2}`;

		if ((a.family == 4 && a.bits == 32) ||
		    (a.family == 6 && a.bits == 128))
		    return a.addr;

		if (a.bits >= 0)
			return `${apply_mask(a.addr, a.bits)}/${a.bits}`;

		return `${a.addr}/${a.mask}`;
	},

	/* the addresses to rewrite to: one, a range or a whole prefix */
	nat_addr: function(a, with_port) {
		let quote = (addr) => (a.family == 6 && with_port) ? `[${addr}]` : addr;

		if (a.range)
			return `${quote(a.addr)}-${quote(a.addr2)}`;

		if (is_host(a))
			return quote(a.addr);

		/* nft takes no port behind a prefix */
		if (with_port) {
			let mask = iptoarr(a.mask);
			let last = arrtoip(map(iptoarr(a.addr), (x, i) => x | (mask[i] ^ 255)));

			return `${quote(a.addr)}-${quote(last)}`;
		}

		return this.cidr(a);
	},

	port: function(p) {
		if (p.min == p.max)
			return `${p.min}`;

		return `${p.min}-${p.max}`;
	},

	set: function(v, force) {
		let seen = {};

		v = filter(to_array(v), item => !seen[item]++);

		if (force || length(v) != 1)
			return `{ ${join(', ', map(v, this.quote))} }`;

		return this.quote(v[0]);
	},

	concat: function(v) {
		return join(' . ', to_array(v));
	},

	ipproto: function(family) {
		switch (family) {
		case 4:
			return "ip";

		case 6:
			return "ip6";
		}
	},

	nfproto: function(family, human_readable) {
		switch (family) {
		case 4:
			return human_readable ? "IPv4" : "ipv4";

		case 6:
			return human_readable ? "IPv6" : "ipv6";

		default:
			return human_readable ? "IPv4/IPv6" : null;
		}
	},

	l4proto: function(family, proto) {
		if (proto.names) {
			let names = [];

			for (let name in proto.names) {
				if (name == 'icmp' && !family)
					push(names, 'icmp', 'ipv6-icmp');
				else if (name == 'icmp' && family == 6)
					push(names, 'ipv6-icmp');
				else
					push(names, name);
			}

			return this.set(uniq(names));
		}

		switch (proto.name) {
		case 'icmp':
			switch (family ?? 0) {
			case 0:
				return this.set(['icmp', 'ipv6-icmp']);

			case 6:
				return 'ipv6-icmp';
			}

		default:
			return proto.name;
		}
	},

	timestamp: function(stamp) {
		return timegm({
			year: stamp.year, mon: stamp.month, mday: stamp.day,
			hour: stamp.hour, min: stamp.min, sec: stamp.sec
		});
	},

	/* nft takes a plain number for UTC and any other notation for local time */
	datetime: function(stamp, utc) {
		if (utc)
			return sprintf('"%d"', this.timestamp(stamp));

		return sprintf('"%04d-%02d-%02d %02d:%02d:%02d"',
		               stamp.year, stamp.month, stamp.day,
		               stamp.hour, stamp.min, stamp.sec);
	},

	date: function(stamp) {
		return sprintf('"%04d-%02d-%02d"', stamp.year, stamp.month, stamp.day);
	},

	datestamp: function(stamp, utc) {
		return exists(stamp, 'hour') ? this.datetime(stamp, utc) : this.date(stamp);
	},

	time: function(stamp, utc) {
		if (utc)
			return sprintf('"%d"', stamp.hour * 3600 + stamp.min * 60 + stamp.sec);

		return sprintf('"%02d:%02d:%02d"', stamp.hour, stamp.min, stamp.sec);
	},

	/* The kernel compares hours in UTC, where the local day does not begin at 0.
	 * So "from 21:00 on" ends at the local midnight only if that is in the match. */
	hours: function(start, stop, utc) {
		return this.time(start ?? { hour: 0, min: 0, sec: 0 }, utc) + "-" +
		       this.time(stop ?? { hour: 23, min: 59, sec: 59 }, utc);
	},

	hex: function(n) {
		return sprintf('0x%x', n);
	},

	is_loopback_dev: function(dev) {
		return !!(+fs.readfile(`/sys/class/net/${dev}/flags`) & 0x8);
	},

	is_loopback_addr: function(addr) {
		return (index(addr, "127.") == 0 || addr == "::1" || addr == "::1/128");
	},

	filter_loopback_devs: function(devs, invert) {
		return null_if_empty(filter(devs, d => (this.is_loopback_dev(d) == invert)));
	},

	filter_loopback_addrs: function(addrs, invert) {
		return null_if_empty(filter(addrs, a => (this.is_loopback_addr(a) == invert)));
	},

	/* the part of a zone match for locally generated packets on the loopback device, or the rest of it */
	split_loopback: function(rule, loopback) {
		let devices_pos = this.filter_loopback_devs(rule.devices_pos, loopback);
		let subnets_pos = rule.devices_pos ? rule.subnets_pos : this.filter_loopback_addrs(rule.subnets_pos, loopback);

		if (rule.devices_pos ? !devices_pos : rule.subnets_pos ? !subnets_pos : loopback)
			return null;

		return { ...rule, devices_pos, subnets_pos, local: loopback };
	},


	input_policy: function(reject_as_drop) {
		return (!reject_as_drop || this.state.defaults.input != 'reject') ? this.state.defaults.input : 'drop';
	},

	output_policy: function(reject_as_drop) {
		return (!reject_as_drop || this.state.defaults.output != 'reject') ? this.state.defaults.output : 'drop';
	},

	forward_policy: function(reject_as_drop) {
		return (!reject_as_drop || this.state.defaults.forward != 'reject') ? this.state.defaults.forward : 'drop';
	},

	default_option: function(flag) {
		return this.state.defaults[flag];
	},

	helpers: function() {
		return this.state.helpers;
	},

	zones: function() {
		return this.state.zones;
	},

	rules: function(chain) {
		return filter(this.state.rules, r => (r.chain == chain));
	},

	redirects: function(chain) {
		return filter(this.state.redirects, r => (r.chain == chain));
	},

	ipsets: function() {
		return this.state.ipsets;
	},

	includes: function(position, chain) {
		let stmts = [];
		let pad = '';
		let pre = '';

		switch (position) {
		case 'table-prepend':
		case 'table-append':
			pad = '\t';
			pre = '\n';
			break;

		case 'chain-prepend':
		case 'chain-append':
			pad = '\t\t';
			break;

		default:
			pre = '\n';
		}

		push(stmts, pre);

		for (let inc in this.state.includes) {
			if (inc.type == 'nftables' && inc.position == position && (!chain || inc.chain == chain)) {
				push(stmts, `${pad}include "${inc.path}"\n`);
				inc.used = true;
			}
		}

		print(length(stmts) > 1 ? join('', stmts) : '');
	},

	/* A rule with "log 0" skips the log of the zone. This is in a chain of its own
	 * then, so that the verdict chain still gets all packets. */
	verdict_chain: function(name, log) {
		return (log !== false && this.state.unlogged_chains?.[name]) ? `log_${name}` : name;
	},

	warn_unused_includes: function() {
		for (let inc in this.state.includes)
			if (inc.type == 'nftables' && !inc.used)
				this.warn("Not including '%s', there is no chain '%s'", inc.path, inc.chain);
	},

	/* have the chain of a zone rendered even if no other section needs it */
	require_chain: function(name) {
		let m = match(name, /^(srcnat|dstnat|helper|notrack|(accept|reject|drop)_(from|to))_(.+)$/);
		let zone = m ? this.parse_zone_ref(m[4])?.zone : null;

		if (!zone)
			return;

		if (m[2])
			zone[(m[3] == "from") ? "sflags" : "dflags"][m[2]] = true;
		else
			/* the flag "dnat" would also accept redirected connections */
			zone.dflags[{ srcnat: "snat", dstnat: "npt" }[m[1]] ?? m[1]] = true;
	},

	parse_setfile: function(set, cb) {
		let fd = fs.open(set.loadfile, "r");

		if (!fd) {
			warn(`Unable to load file '${set.loadfile}' for set '${set.name}': ${fs.error()}\n`);
			return;
		}

		let count = 0;

		for (let line = fd.read("line"); length(line); line = fd.read("line")) {
			line = trim(line);

			if (length(line) == 0 || ord(line) == 35)
				continue;

			let v = this.parse_ipsetentry(line, set);

			if (!v) {
				this.warn(`Skipping invalid entry '${line}' in file '${set.loadfile}' for set '${set.name}'`);
				continue;
			}

			cb(v);

			count++;
		}

		fd.close();

		return count;
	},

	/* nft merges overlapping entries only if a set has a single field. In other
	 * sets it refuses an entry whose first or last address lies in an entry that
	 * is loaded already. Leave out what other entries cover, and put the rest
	 * into an order that nft accepts. */
	filter_overlaps: function(set, entries) {
		let bounds = (value, type) => {
			if (type == "ether_addr") {
				let macs = map(split(value, "-"), mac => replace(mac, /:/g, ""));

				return [ macs[0], macs[1] ?? macs[0] ];
			}

			let a = this.parse_subnet(value)[0];
			let mask = iptoarr(a.range ? arrtoip(map(iptoarr(a.addr), () => 255)) : a.mask);

			return [
				hexenc(chr(...map(iptoarr(a.addr), (x, i) => x & mask[i]))),
				hexenc(chr(...map(iptoarr(a.addr2 ?? a.addr), (x, i) => x | (mask[i] ^ 255))))
			];
		};

		let covers = (a, b) => !length(filter(a.fields, (x, i) => x[0] > b.fields[i][0] || x[1] < b.fields[i][1]));
		let overlaps = (a, b) => !length(filter(a.fields, (x, i) => x[0] > b.fields[i][1] || x[1] < b.fields[i][0]));
		let contains = (a, b, end) => !length(filter(a.fields, (x, i) => x[0] > b.fields[i][end] || x[1] < b.fields[i][end]));
		let groups = {}, items = [], crossing = [];

		/* entries with another port do not overlap */
		for (let i, entry in entries) {
			let item = { pos: i, entry, fields: [], after: [] }, key = "";

			for (let n, value in entry) {
				if (set.types[n] == "inet_service")
					key += `${value} `;
				else
					push(item.fields, bounds(value, set.types[n]));
			}

			push(items, item);
			push(groups[key] ||= [], item);
		}

		for (let key, group in groups) {
			/* go along the field that tells most of them apart */
			let field = 0, most = 0;

			for (let n, range in group[0].fields) {
				let count = length(uniq(map(group, e => e.fields[n][0])));

				if (count > most) {
					field = n;
					most = count;
				}
			}

			let open = [];

			for (let item in sort(group, (a, b) => (a.fields[field][0] < b.fields[field][0]) ? -1 : (a.fields[field][0] > b.fields[field][0]))) {
				open = filter(open, o => !o.skip && o.fields[field][1] >= item.fields[field][0]);

				let others = filter(open, o => overlaps(o, item));

				if (length(filter(others, o => covers(o, item)))) {
					item.skip = true;
					continue;
				}

				for (let o in others) {
					if (covers(item, o))
						o.skip = true;
					else
						push(crossing, [ o, item ]);
				}

				push(open, item);
			}
		}

		let warn_overlap = (item, other) => {
			item.skip = item.refused = true;
			this.warn("Set '%s' ignoring entry '%s', it overlaps with '%s'",
				set.name, join(" ", item.entry), join(" ", other.entry));
		};

		for (let pair in crossing) {
			let a = pair[0], b = pair[1];

			if (a.skip || b.skip)
				continue;

			let a_first = contains(b, a, 0) || contains(b, a, 1);
			let b_first = contains(a, b, 0) || contains(a, b, 1);

			if (a_first && b_first)
				(a.pos < b.pos) ? warn_overlap(b, a) : warn_overlap(a, b);
			else if (a_first)
				push(b.after, a);
			else if (b_first)
				push(a.after, b);
		}

		let rv = [], add;

		add = (item) => {
			if (item.skip || item.added)
				return;

			item.added = "started";

			for (let other in item.after) {
				if (other.added == "started")
					return warn_overlap(item, other);

				add(other);
			}

			item.added = true;
			push(rv, item.entry);
		};

		map(items, add);

		/* what only a refused entry covered comes back */
		if (length(filter(items, item => item.refused)))
			return this.filter_overlaps(set, map(filter(items, item => !item.refused), item => item.entry));

		return rv;
	},

	foreach_setentry: function(set, cb) {
		let entries = [];
		let add = (set.interval && length(set.types) > 1) ? (entry) => push(entries, entry) : cb;

		map(set.entries, add);

		if (set.loadfile)
			this.parse_setfile(set, add);

		map(this.filter_overlaps(set, entries), cb);
	},

	print_setentries: function(set) {
		let first = true;
		let printer = (entry) => {
			if (first) {
				print("\t\telements = {\n");
				first = false;
			}

			print("\t\t\t", join(" . ", entry), ",\n");
		};

		this.foreach_setentry(set, printer);

		if (!first)
			print("\t\t}\n");
	},

	parse_helper: function(data) {
		let helper = this.parse_options(data, {
			name: [ "string", null, REQUIRED ],
			description: [ "string" ],
			module: [ "string" ],
			family: [ "family" ],
			proto: [ "protocol", null, PARSE_LIST | FLATTEN_LIST | NO_INVERT ],
			port: [ "port", null, REQUIRED | NO_INVERT ]
		});

		if (helper === false) {
			this.warn("Helper definition '%s' skipped due to invalid options", data.name || data['.name']);
			return;
		}
		else if (helper.proto.any) {
			this.warn("Helper definition '%s' must not specify wildcard protocol", data.name || data['.name']);
			return;
		}
		else if (length(helper.proto) > 1) {
			this.warn("Helper definition '%s' must not specify multiple protocols", data.name || data['.name']);
			return;
		}

		helper.available = (fs.stat(`/sys/module/${helper.module}`)?.type == "directory");

		push(this.state.helpers ||= [], helper);
	},

	parse_defaults: function(data) {
		if (this.state.defaults) {
			this.warn_section(data, ": ignoring duplicate defaults section");
			return;
		}

		let defs = this.parse_options(data, {
			input: [ "policy", "drop" ],
			output: [ "policy", "drop" ],
			forward: [ "policy", "drop" ],

			drop_invalid: [ "bool" ],
			tcp_reject_code: [ "reject_code", "tcp-reset" ],
			any_reject_code: [ "reject_code", "port-unreachable" ],

			syn_flood: [ "bool" ],
			synflood_protect: [ "bool" ],
			synflood_rate: [ "limit", "25/second" ],
			synflood_burst: [ "int", "50" ],

			tcp_syncookies: [ "bool", null, UNSUPPORTED ],
			tcp_ecn: [ "int", null, UNSUPPORTED ],
			tcp_window_scaling: [ "bool", null, UNSUPPORTED ],

			accept_redirects: [ "bool", null, UNSUPPORTED ],
			accept_source_route: [ "bool", null, UNSUPPORTED ],

			auto_helper: [ "bool", "1" ],
			custom_chains: [ "bool", null, UNSUPPORTED ],
			disable_ipv6: [ "bool", null, UNSUPPORTED ],
			flow_offloading: [ "bool", "0" ],
			flow_offloading_hw: [ "bool", "0" ],

			auto_includes: [ "bool", "1" ]
		});

		if (defs === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}

		if (defs.synflood_protect === null)
			defs.synflood_protect = defs.syn_flood;

		delete defs.syn_flood;

		this.state.defaults = defs;
	},

	parse_zone: function(data) {
		let policy_def = (!data[".name"] && data.type == "zone")
			? "drop"
			: (this.state.defaults ? null : "drop");

		let zone = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			name: [ "zonename", null, REQUIRED ],
			family: [ "family" ],

			network: [ "device", null, PARSE_LIST ],
			device: [ "device", null, PARSE_LIST ],
			subnet: [ "network", null, PARSE_LIST ],

			input: [ "policy", policy_def ?? this.state.defaults.input ],
			output: [ "policy", policy_def ?? this.state.defaults.output ],
			forward: [ "policy", policy_def ?? this.state.defaults.forward ],

			masq: [ "bool" ],
			masq_allow_invalid: [ "bool" ],
			masq_src: [ "network", null, PARSE_LIST ],
			masq_dest: [ "network", null, PARSE_LIST ],

			masq6: [ "bool" ],

			extra: [ "string", null, UNSUPPORTED ],
			extra_src: [ "string", null, UNSUPPORTED ],
			extra_dest: [ "string", null, UNSUPPORTED ],

			mtu_fix: [ "bool" ],
			custom_chains: [ "bool", null, UNSUPPORTED ],

			log: [ "int" ],
			log_limit: [ "limit" ],

			auto_helper: [ "bool", "1" ],
			helper: [ "cthelper", null, PARSE_LIST ],

			counter: [ "bool", "1" ]
		});

		if (zone === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!zone.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}

		if (filter(this.state.zones, z => this.zone_symbol(z) == this.zone_symbol(zone))?.[0]) {
			this.warn_section(data, "has a duplicate name, ignoring section");
			return;
		}

		if (!data[".name"]) {
			let uci_names = [];

			this.cursor.foreach("firewall", "zone", s => push(uci_names, s.name));

			if (index(uci_names, zone.name) >= 0) {
				this.warn_section(data, "duplicates a uci zone, ignoring section");
				return;
			}
		}

		for (let helper in zone.helper) {
			if (!helper.available) {
				this.warn_section(data, `uses unavailable ct helper '${zone.helper.name}'`);
			}
		}

		if (zone.mtu_fix && this.kernel < 0x040a0000) {
			this.warn_section(data, "option 'mtu_fix' requires kernel 4.10 or later");
			return;
		}

		if (this.state.defaults?.auto_helper === false)
			zone.auto_helper = false;

		let match_devices = [];
		let related_physdevs = [];
		let related_l3devs = [];
		let related_subnets = [];
		let related_ubus_networks = [];
		let match_subnets, masq_src_subnets, masq_dest_subnets;

		for (let name, net in this.state.networks) {
			if (net.zone === zone.name)
				push(related_ubus_networks, { invert: false, device: name });
		}

		zone.network = [ ...to_array(zone.network), ...related_ubus_networks ];

		for (let e in zone.network) {
			if (exists(this.state.networks, e.device)) {
				let net = this.state.networks[e.device];

				if (net.device) {
					push(match_devices, {
						invert: e.invert,
						device: net.device
					});
				}

				if (net.physdev && !e.invert)
					push(related_physdevs, net.physdev);

				if (net.device && net.device != net.physdev && !e.invert)
					push(related_l3devs, net.device);

				push(related_subnets, ...(net.ipaddrs || []));
			}
		}

		push(match_devices, ...to_array(zone.device));

		match_subnets = subnets_split_af(zone.subnet);
		masq_src_subnets = subnets_split_af(zone.masq_src);
		masq_dest_subnets = subnets_split_af(zone.masq_dest);

		push(related_subnets, ...(match_subnets[0] || []), ...(match_subnets[1] || []));

		let match_rules = [];

		let add_rule = (family, devices, subnets, zone) => {
			let r = {};

			r.family = family;

			r.devices_pos = null_if_empty(devices[0]);
			r.devices_neg = null_if_empty(devices[1]);
			r.devices_neg_wildcard = null_if_empty(devices[2]);

			r.subnets_pos = map(subnets[0], this.cidr);
			r.subnets_neg = map(subnets[1], this.cidr);
			r.subnets_masked = subnets[2];

			push(match_rules, r);
		};

		let family = infer_family(zone.family, [
			match_subnets, "subnet list"
		]);

		if (type(family) == "string") {
			this.warn_section(data, `${family}, skipping`);
			return;
		}

		// group non-inverted device matches into wildcard and non-wildcard ones
		let devices = [], plain_devices = [], plain_invert_devices = [], wildcard_invert_devices = [];
		let any_device = length(filter(match_devices, d => !d.invert && (d.any || d.device == "+"))) > 0;

		for (let device in match_devices) {
			let m = match(device.any ? "+" : device.device, /^([^+]*)(\+)?$/);

			// match no device instead, a zone without any device match
			// would cover all of them
			if (!m) {
				this.warn_section(data, `ignoring invalid wildcard pattern '${device.device}'`);
				device.device = '/never/';
				device.invert = false;

				if (!any_device)
					push(plain_devices, device.device);

				continue;
			}

			// nftables does not support wildcard only matches, so leave the
			// match out for `+` (match any device), and other names with it
			let covered = any_device && !device.invert;

			// replace inverted `+` (match no device) with invalid pattern
			if (device.invert && m[0] == '+') {
				device.device = '/never/';
				device.invert = false;
			}

			// replace "name+" matches with "name*"
			else if (m[1] && m[2] == '+')
				device.device = m[1] + '*';

			device.wildcard = !!m[2];

			if (covered)
				continue;

			if (!device.invert && device.wildcard) {
				if (!length(filter(devices, group => group[0][0] == device.device)))
					push(devices, [ [ device.device ], plain_invert_devices, wildcard_invert_devices ]);
			}
			else if (!device.invert)
				push(plain_devices, device.device);
			else if (device.wildcard)
				push(wildcard_invert_devices, device.device);
			else
				push(plain_invert_devices, device.device);
		}

		if (length(plain_devices))
			push(devices, [
				plain_devices,
				plain_invert_devices,
				wildcard_invert_devices
			]);
		else if (!length(devices))
			push(devices, [
				null,
				plain_invert_devices,
				wildcard_invert_devices
			]);

		// emit zone jump rules for each device group
		if (!matches_nothing(zone.subnet) &&
		    (length(match_devices) || length(match_subnets[0]) || length(match_subnets[1]))) {
			for (let devgroup in devices) {
				// check if there's no AF specific bits, in this case we can do AF agnostic matching
				if (!family && !length(match_subnets[0]) && !length(match_subnets[1])) {
					add_rule(0, devgroup, [], zone);
				}

				// we need to emit one or two AF specific rules
				else {
					if (!family || family == 4)
						for (let subnets in subnets_group_by_masking(match_subnets[0]))
							add_rule(4, devgroup, subnets, zone);

					if (!family || family == 6)
						for (let subnets in subnets_group_by_masking(match_subnets[1]))
							add_rule(6, devgroup, subnets, zone);
				}
			}
		}

		zone.family = family;

		zone.match_rules = match_rules;

		zone.masq4_src_subnets = matches_nothing(zone.masq_src, 4) ? [] : subnets_group_by_masking(masq_src_subnets[0]);
		zone.masq4_dest_subnets = matches_nothing(zone.masq_dest, 4) ? [] : subnets_group_by_masking(masq_dest_subnets[0]);

		zone.masq6_src_subnets = matches_nothing(zone.masq_src, 6) ? [] : subnets_group_by_masking(masq_src_subnets[1]);
		zone.masq6_dest_subnets = matches_nothing(zone.masq_dest, 6) ? [] : subnets_group_by_masking(masq_dest_subnets[1]);

		zone.sflags = {};
		zone.sflags[zone.input] = true;

		zone.dflags = {};
		zone.dflags[zone.output] = true;
		zone.dflags[zone.forward] = true;

		zone.match_devices = map(filter(match_devices, d => !d.invert), d => d.device);
		zone.match_subnets = map(filter(related_subnets, s => !s.invert && s.bits != -1), this.cidr);

		zone.related_subnets = related_subnets;
		zone.related_physdevs = related_physdevs;
		zone.related_l3devs = related_l3devs;

		if (zone.masq || zone.masq6)
			zone.dflags.snat = true;

		if ((zone.auto_helper && !(zone.masq || zone.masq6)) || length(zone.helper)) {
			zone.dflags.helper = false;

			for (let helper in (length(zone.helper) ? zone.helper : this.state.helpers)) {
				if (!helper.available)
					continue;

				for (let proto in helper.proto) {
					push(this.state.rules ||= [], {
						chain: `helper_${zone.name}`,
						family: helper.family,
						name: helper.description || helper.name,
						proto: proto,
						src: zone,
						dports_pos: [ this.port(helper.port) ],
						has_ports: true,
						target: "helper",
						set_helper: helper
					});
					zone.dflags.helper = true;
				}
			}
		}

		push(this.state.zones ||= [], zone);
	},

	parse_forwarding: function(data) {
		let fwd = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			name: [ "string" ],
			family: [ "family" ],

			src: [ "zone_ref", null, REQUIRED ],
			dest: [ "zone_ref", null, REQUIRED ]
		});

		if (fwd === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!fwd.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}

		let add_rule = (family, fwd) => {
			let f = {
				...fwd,

				family: family,
				proto: { any: true }
			};

			f.name ||= `Accept ${fwd.src.any ? "any" : fwd.src.zone.name} to ${fwd.dest.any ? "any" : fwd.dest.zone.name} ${family ? `${this.nfproto(family, true)} ` : ''}forwarding`;
			f.chain = fwd.src.any ? "forward" : `forward_${fwd.src.zone.name}`;

			if (fwd.dest.any)
				f.target = "accept";
			else
				f.jump_chain = `accept_to_${fwd.dest.zone.name}`;

			push(this.state.rules ||= [], f);
		};


		/* inherit family restrictions from related zones */
		let family = infer_family(fwd.family, [
			fwd.src?.zone, "source zone",
			fwd.dest?.zone, "destination zone"
		]);

		if (type(family) == "string") {
			this.warn_section(data, `${family}, skipping`);
			return;
		}

		add_rule(family, fwd);

		if (fwd.dest.zone)
			fwd.dest.zone.dflags.accept = true;
	},

	parse_rule: function(data) {
		let rule = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			name: [ "string", this.section_id(data[".name"]) ],
			_name: [ "string", null, DEPRECATED ],
			family: [ "family" ],

			src: [ "zone_ref" ],
			dest: [ "zone_ref" ],

			device: [ "device", null, NO_INVERT ],
			direction: [ "direction" ],

			ipset: [ "setmatch", null, PARSE_LIST | LITERAL_LIST ],
			helper: [ "cthelper" ],
			set_helper: [ "cthelper", null, NO_INVERT ],

			proto: [ "protocol", "tcpudp", PARSE_LIST | FLATTEN_LIST ],

			src_ip: [ "network", null, PARSE_LIST ],
			src_mac: [ "mac", null, PARSE_LIST ],
			src_port: [ "port", null, PARSE_LIST ],

			dest_ip: [ "network", null, PARSE_LIST ],
			dest_port: [ "port", null, PARSE_LIST ],

			icmp_type: [ "icmptype", null, PARSE_LIST ],
			extra: [ "string", null, UNSUPPORTED | NARROWING ],

			limit: [ "limit" ],
			limit_burst: [ "int" ],

			utc_time: [ "bool" ],
			start_date: [ "date" ],
			stop_date: [ "date" ],
			start_time: [ "time" ],
			stop_time: [ "time" ],
			weekdays: [ "weekdays" ],
			monthdays: [ "monthdays", null, UNSUPPORTED | NARROWING ],

			mark: [ "mark" ],
			set_mark: [ "mark", null, NO_INVERT ],
			set_xmark: [ "mark", null, NO_INVERT ],

			dscp: [ "dscp" ],
			set_dscp: [ "dscp", null, NO_INVERT ],

			counter: [ "bool", "1" ],
			log: [ "string" ],
			log_limit: [ "limit" ],

			target: [ "target" ]
		});

		if (rule === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!rule.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}
		else if (rule.lacks_match && !(rule.target in [ "drop", "reject" ])) {
			this.warn_section(data, "would match more traffic than configured, skipping");
			return;
		}

		if (rule.target == "helper" && !rule.src?.zone) {
			this.warn_section(data, "must specify a source zone for target 'helper'");
			return;
		}
		else if (rule.target == "notrack" && !(rule.src ? rule.src.zone : rule.dest)) {
			this.warn_section(data, "must specify a source zone or only a destination for target 'notrack'");
			return;
		}
		else if (rule.target == "dscp" && !rule.set_dscp) {
			this.warn_section(data, "must specify option 'set_dscp' for target 'dscp'");
			return;
		}
		else if (rule.target == "mark" && !rule.set_mark && !rule.set_xmark) {
			this.warn_section(data, "must specify option 'set_mark' or 'set_xmark' for target 'mark'");
			return;
		}
		else if (rule.target == "helper" && !rule.set_helper) {
			this.warn_section(data, "must specify option 'set_helper' for target 'helper'");
			return;
		}
		else if (rule.device?.any) {
			this.warn_section(data, "must not specify '*' as device");
			return;
		}

		if ((rule.src_port || rule.dest_port) && !length(filter(rule.proto, p => p.invert)) && !ensure_tcpudp(rule.proto)) {
			if (!(rule.target in [ "drop", "reject" ])) {
				this.warn_section(data, "specifies ports but no UDP/TCP protocol, ignoring section");
				return;
			}

			/* without the rule, all of the traffic would pass */
			this.warn_section(data, "specifies ports but no UDP/TCP protocol, ignoring the ports");
			delete rule.src_port;
			delete rule.dest_port;
		}

		let protos_neg = filter(rule.proto, p => p.invert);

		if (length(protos_neg)) {
			if (length(protos_neg) != length(rule.proto) || length(filter(protos_neg, p => p.any))) {
				this.warn_section(data, "must not mix negated and plain protocols or negate 'all'");
				return;
			}
			else if (rule.src_port || rule.dest_port || rule.icmp_type) {
				this.warn_section(data, "must not combine a negated protocol with port or ICMP type matches");
				return;
			}

			/* a negated protocol list matches none of its protocols, so it becomes one rule */
			if (length(protos_neg) > 1)
				rule.proto = [ { invert: true, names: map(protos_neg, p => p.name) } ];
		}

		if (matches_nothing(rule.src_ip) || matches_nothing(rule.dest_ip)) {
			this.warn_section(data, "refers to a network without an address, skipping");
			return;
		}

		if (rule.start_date && rule.stop_date && this.timestamp(rule.start_date) > this.timestamp(rule.stop_date)) {
			this.warn_section(data, "has a 'start_date' after its 'stop_date', skipping");
			return;
		}

		if (rule.utc_time && rule.weekdays)
			this.warn_section(data, "matches weekdays in local time, which nft offers no UTC variant of");

		switch (this.parse_bool(rule.log)) {
		case true:
			rule.log = `${rule.name}: `;
			break;

		case false:
			rule.log = false;
		}

		let ipsets = this.resolve_setmatches(data, rule.ipset, rule.proto);

		if (ipsets === null)
			return;

		let need_src_action_chain = (rule) => (rule.src?.zone?.log && rule.target != "accept");

		let add_rule = (family, proto, saddrs, daddrs, sports, dports, icmptypes, icmpcodes, ipsets, rule) => {
			let r = {
				...rule,

				family: family,
				proto: proto,
				has_addrs: !!(saddrs[0] || saddrs[1] || saddrs[2] || daddrs[0] || daddrs[1] || daddrs[2]),
				has_ports: !!(length(sports) || length(dports)),
				saddrs_pos: map(saddrs[0], this.cidr),
				saddrs_neg: map(saddrs[1], this.cidr),
				saddrs_masked: saddrs[2],
				daddrs_pos: map(daddrs[0], this.cidr),
				daddrs_neg: map(daddrs[1], this.cidr),
				daddrs_masked: daddrs[2],
				sports_pos: map(filter_pos(sports), this.port),
				sports_neg: map(filter_neg(sports), this.port),
				dports_pos: map(filter_pos(dports), this.port),
				dports_neg: map(filter_neg(dports), this.port),
				smacs_pos: map(filter_pos(rule.src_mac), m => m.mac),
				smacs_neg: map(filter_neg(rule.src_mac), m => m.mac),
				icmp_types: map(icmptypes, i => (family == 4 ? i.type : i.type6)),
				icmp_codes: map(icmpcodes, ic => `${(family == 4) ? ic.type : ic.type6} . ${(family == 4) ? ic.code_min : ic.code6_min}`)
			};

			if (!length(r.icmp_types))
				delete r.icmp_types;

			if (!length(r.icmp_codes))
				delete r.icmp_codes;

			if (r.set_mark) {
				r.set_xmark = {
					invert: r.set_mark.invert,
					mark:   r.set_mark.mark,
					mask:   r.set_mark.mark | r.set_mark.mask
				};

				delete r.set_mark;
			}

			delete r.ipset;

			for (let e in ipsets) {
				let set_types = map_setmatch(e.set, e.match, proto.name);

				if (!set_types || set_types !== set_types) {
					this.warn_section(data, `references set '${e.set.name}' that cannot be matched here, skipping`);
					return;
				}

				push(r.setmatches ||= [], { ...e.match, name: e.set.name, fields: set_types });
			}

			/* the zones that the rule has to match itself */
			let match_src, match_dest;

			if (r.target == "notrack" && !r.src) {
				r.chain = "raw_output";
				match_dest = r.dest.zone;
			}
			else if (r.target in [ "notrack", "helper" ]) {
				r.chain = `${r.target}_${r.src.zone.name}`;
				match_dest = r.dest?.zone;

				/* the chain also serves the output hook then, where nft has no route lookup */
				if (match_dest && length(filter(r.src.zone.match_rules, m => this.split_loopback(m, true)))) {
					this.warn_section(data, "cannot match a destination zone for the loopback device, skipping");
					return;
				}

				/* like an input rule, unless the addresses say where the traffic goes */
				r.to_router = (r.target == "notrack" && !r.dest && !length(r.daddrs_pos) &&
					!length(filter(r.daddrs_masked, a => !a.invert)) &&
					!length(filter(r.setmatches, m => !m.invert && length(filter(m.fields, f => match(f, /daddr/))))));

				r.src.zone.dflags[r.target] = true;
			}
			else if (r.target == "mark" || r.target == "dscp") {
				if ((r.src?.any && r.dest?.any) || (r.src?.zone && r.dest?.zone))
					r.chain = "mangle_forward";
				else if (r.src?.any && r.dest?.zone)
					r.chain = "mangle_postrouting";
				else if (r.src?.zone && r.dest?.any)
					r.chain = "mangle_prerouting";
				else if (r.src && !r.dest)
					r.chain = "mangle_input";
				else
					r.chain = "mangle_output";

				match_src = r.src?.zone;
				match_dest = r.dest?.zone;

				if (match_src)
					match_src.dflags[r.target] = true;

				if (match_dest)
					match_dest.dflags[r.target] = true;
			}
			else {
				let log_zone;

				r.chain = "output";

				if (r.src) {
					if (!r.src.any)
						r.chain = `${r.dest ? "forward" : "input"}_${r.src.zone.name}`;
					else
						r.chain = r.dest ? "forward" : "input";
				}

				if (r.dest && !r.src) {
					if (!r.dest.any)
						r.chain = sprintf("output_%s", r.dest.zone.name);
					else
						r.chain = "output";
				}

				if (r.target && r.dest && !r.dest.any) {
					r.jump_chain = `${r.target}_to_${r.dest.zone.name}`;
					r.dest.zone.dflags[r.target] = true;
					log_zone = r.dest.zone;
				}
				else if (r.target && need_src_action_chain(r)) {
					r.jump_chain = `${r.target}_from_${r.src.zone.name}`;
					r.src.zone.sflags[r.target] = true;
					log_zone = r.src.zone;
				}
				else if (r.target == "reject")
					r.jump_chain = "handle_reject";

				/* that chain matches the zone, but some rules log ahead of it or have none */
				if (r.src && (r.log || !r.target))
					match_dest = r.dest?.zone;

				if (r.log === false && r.target != "accept" && (log_zone?.log & 1))
					(this.state.unlogged_chains ||= {})[r.jump_chain] = true;
			}

			if (r.device) {
				r[r.direction ? "oifnames" : "iifnames"] = [ r.device.device ];

				if (r.direction)
					match_dest = null;
				else
					match_src = null;
			}

			/* A zone without devices matches nothing, so it gets no rule. One of
			 * several device groups or families gets one for each of them. */
			for (let src_match in match_src ? zone_matches(match_src) : [ null ]) {
				for (let dest_match in match_dest ? zone_matches(match_dest) : [ null ]) {
					let families = filter([ family, src_match?.family, dest_match?.family ], f => f);

					if (!length(filter(families, f => f != families[0])))
						push(this.state.rules ||= [], {
							...r, src_match, dest_match, family: families[0] ?? family
						});
				}
			}
		};

		for (let proto in rule.proto) {
			let sip, dip, sports, dports, itypes4, itypes6;
			let family = rule.family;

			/* a port set cannot match a protocol without ports; skip the protocol
			   instead of emitting an invalid rule */
			let inapplicable = filter(ipsets, e => (('inet_service' in e.set.types) && proto.name != 'tcp' && proto.name != 'udp'));

			if (length(inapplicable)) {
				this.warn_section(data, `references set '${inapplicable[0].set.name}' with port match which does not apply to protocol '${proto.name}', skipping this protocol`);
				continue;
			}

			switch (proto.name) {
			case "icmp":
				itypes4 = filter(rule.icmp_type || [], family_is_ipv4);
				itypes6 = filter(rule.icmp_type || [], family_is_ipv6);
				break;

			case "ipv6-icmp":
				family = 6;
				itypes6 = filter(rule.icmp_type || [], family_is_ipv6);
				break;

			case "tcp":
			case "udp":
				sports = rule.src_port;
				dports = rule.dest_port;
				break;
			}

			sip = subnets_split_af(rule.src_ip);
			dip = subnets_split_af(rule.dest_ip);

			family = infer_family(family, [
				map(ipsets, e => e.set), "set match",
				sip, "source IP",
				dip, "destination IP",
				rule.src?.zone, "source zone",
				rule.dest?.zone, "destination zone",
				rule.helper, "helper match",
				rule.set_helper, "helper to set"
			]);

			if (type(family) == "string") {
				this.warn_section(data, `${family}, skipping`);
				continue;
			}

			let has_ipv4_specifics = (length(sip[0]) || length(dip[0]) || length(itypes4) || rule.dscp !== null);
			let has_ipv6_specifics = (length(sip[1]) || length(dip[1]) || length(itypes6) || rule.dscp !== null);

			/* if no family was configured, infer target family from IP addresses */
			if (family === null) {
				if (has_ipv4_specifics && !has_ipv6_specifics)
					family = 4;
				else if (has_ipv6_specifics && !has_ipv4_specifics)
					family = 6;
				else
					family = 0;
			}

			/* check if there's no AF specific bits, in this case we can do an AF agnostic rule */
			if (!family && rule.target != "dscp" && !has_ipv4_specifics && !has_ipv6_specifics) {
				add_rule(0, proto, [], [], sports, dports, null, null, ipsets, rule);
			}

			/* we need to emit one or two AF specific rules */
			else {
				if (family == 0 || family == 4) {
					let icmp_types = filter(itypes4, i => (i.code_min == 0 && i.code_max == 0xFF));
					let icmp_codes = filter(itypes4, i => (i.code_min != 0 || i.code_max != 0xFF));

					for (let saddrs in subnets_group_by_masking(sip[0])) {
						for (let daddrs in subnets_group_by_masking(dip[0])) {
							if (length(icmp_types) || (!length(icmp_types) && !length(icmp_codes)))
								add_rule(4, proto, saddrs, daddrs, sports, dports, icmp_types, null, ipsets, rule);

							if (length(icmp_codes))
								add_rule(4, proto, saddrs, daddrs, sports, dports, null, icmp_codes, ipsets, rule);
						}
					}
				}

				if (family == 0 || family == 6) {
					let icmp_types = filter(itypes6, i => (i.code_min == 0 && i.code_max == 0xFF));
					let icmp_codes = filter(itypes6, i => (i.code_min != 0 || i.code_max != 0xFF));

					for (let saddrs in subnets_group_by_masking(sip[1])) {
						for (let daddrs in subnets_group_by_masking(dip[1])) {
							if (length(icmp_types) || (!length(icmp_types) && !length(icmp_codes)))
								add_rule(6, proto, saddrs, daddrs, sports, dports, icmp_types, null, ipsets, rule);

							if (length(icmp_codes))
								add_rule(6, proto, saddrs, daddrs, sports, dports, null, icmp_codes, ipsets, rule);
						}
					}
				}
			}
		}
	},

	parse_redirect: function(data) {
		let redir = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			name: [ "string", this.section_id(data[".name"]) ],
			_name: [ "string", null, DEPRECATED ],
			family: [ "family" ],

			src: [ "zone_ref" ],
			dest: [ "zone_ref" ],

			ipset: [ "setmatch", null, PARSE_LIST | LITERAL_LIST ],
			helper: [ "cthelper", null, NO_INVERT ],

			proto: [ "protocol", "tcpudp", PARSE_LIST | FLATTEN_LIST | NO_INVERT ],

			src_ip: [ "network" ],
			src_mac: [ "mac", null, PARSE_LIST ],
			src_port: [ "port" ],

			src_dip: [ "network" ],
			src_dport: [ "port" ],

			dest_ip: [ "network" ],
			dest_port: [ "port" ],

			extra: [ "string", null, UNSUPPORTED | NARROWING ],

			limit: [ "limit" ],
			limit_burst: [ "int" ],

			utc_time: [ "bool" ],
			start_date: [ "date" ],
			stop_date: [ "date" ],
			start_time: [ "time" ],
			stop_time: [ "time" ],
			weekdays: [ "weekdays" ],
			monthdays: [ "monthdays", null, UNSUPPORTED | NARROWING ],

			mark: [ "mark" ],

			reflection: [ "bool", "1" ],
			reflection_src: [ "reflection_source", "internal" ],

			reflection_zone: [ "zone_ref", null, PARSE_LIST ],

			counter: [ "bool", "1" ],
			log: [ "string" ],
			log_limit: [ "limit" ],

			target: [ "target", "dnat" ]
		});

		if (redir === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!redir.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}
		else if (redir.lacks_match) {
			this.warn_section(data, "would match more traffic than configured, skipping");
			return;
		}

		if ((redir.src_port || redir.src_dport || redir.dest_port) && !ensure_tcpudp(redir.proto)) {
			this.warn_section(data, "specifies ports but no UDP/TCP protocol, ignoring section");
			return;
		}

		if (!(redir.target in ["dnat", "snat"])) {
			this.warn_section(data, "has invalid target specified, defaulting to dnat");
			redir.target = "dnat";
		}

		if (matches_nothing(redir.src_ip) || matches_nothing(redir.src_dip) || matches_nothing(redir.dest_ip)) {
			this.warn_section(data, "refers to a network without an address, skipping");
			return;
		}

		if (redir.start_date && redir.stop_date && this.timestamp(redir.start_date) > this.timestamp(redir.stop_date)) {
			this.warn_section(data, "has a 'start_date' after its 'stop_date', skipping");
			return;
		}

		if (redir.utc_time && redir.weekdays)
			this.warn_section(data, "matches weekdays in local time, which nft offers no UTC variant of");

		switch (this.parse_bool(redir.log)) {
		case true:
			redir.log = `${redir.name}: `;
			break;

		case false:
			delete redir.log;
		}

		let ipsets = this.resolve_setmatches(data, redir.ipset, redir.proto);

		if (ipsets === null)
			return;

		let resolve_dest = (redir) => {
			for (let zone in this.state.zones) {
				for (let zone_addr in zone.related_subnets) {
					for (let dest_addr in redir.dest_ip.addrs) {
						if (dest_addr.family != zone_addr.family)
							continue;

						let a = apply_mask(dest_addr.addr, zone_addr.mask);
						let b = apply_mask(zone_addr.addr, zone_addr.mask);

						if (a != b)
							continue;

						redir.dest = {
							any: false,
							zone: zone
						};

						return true;
					}
				}
			}

			return false;
		};

		if (redir.target == "dnat") {
			if (!redir.src)
				return this.warn_section(data, "has no source specified");
			else if (redir.src.any)
				return this.warn_section(data, "must not have source '*' for dnat target");
			else if (redir.dest_ip && redir.dest_ip.invert)
				return this.warn_section(data, "must not specify a negated 'dest_ip' value");
			else if (redir.dest_ip && length(filter(redir.dest_ip.addrs, a => a.bits == -1)))
				return this.warn_section(data, "must not use non-contiguous masks in 'dest_ip'");

			if (!redir.dest && redir.dest_ip && resolve_dest(redir))
				this.warn_section(data, `does not specify a destination, assuming '${redir.dest.zone.name}'`);

			if (redir.reflection && redir.dest?.zone && redir.src.zone.masq) {
				redir.dest.zone.dflags.accept = true;
				redir.dest.zone.dflags.dnat = true;
				redir.dest.zone.dflags.snat = true;
			}

			if (redir.helper)
				redir.src.zone.dflags.helper = true;

			redir.src.zone.dflags[redir.target] = true;
		}
		else {
			if (!redir.dest)
				return this.warn_section(data, "has no destination specified");
			else if (redir.dest.any)
				return this.warn_section(data, "must not have destination '*' for snat target");
			else if (!redir.src_dip)
				return this.warn_section(data, "has no 'src_dip' option specified");
			else if (redir.src_dip.invert)
				return this.warn_section(data, "must not specify a negated 'src_dip' value");
			else if (length(filter(redir.src_dip.addrs, a => a.bits == -1)))
				return this.warn_section(data, "must not use non-contiguous masks in 'src_dip'");
			else if (redir.src_mac)
				return this.warn_section(data, "must not use 'src_mac' option for snat target");
			else if (redir.helper)
				return this.warn_section(data, "must not use 'helper' option for snat target");

			redir.dest.zone.dflags[redir.target] = true;
		}

		let add_rule = (family, proto, saddrs, daddrs, raddrs, sport, dport, rport, ipsets, redir) => {
			let r = {
				...redir,

				family: family,
				proto: proto,
				has_addrs: !!(saddrs[0] || saddrs[1] || saddrs[2] || daddrs[0] || daddrs[1] || daddrs[2]),
				has_ports: !!(sport || dport),
				saddrs_pos: map(saddrs[0], this.cidr),
				saddrs_neg: map(saddrs[1], this.cidr),
				saddrs_masked: saddrs[2],
				daddrs_pos: map(daddrs[0], this.cidr),
				daddrs_neg: map(daddrs[1], this.cidr),
				daddrs_masked: daddrs[2],
				sports_pos: map(filter_pos(to_array(sport)), this.port),
				sports_neg: map(filter_neg(to_array(sport)), this.port),
				dports_pos: map(filter_pos(to_array(dport)), this.port),
				dports_neg: map(filter_neg(to_array(dport)), this.port),
				smacs_pos: map(filter_pos(redir.src_mac), m => m.mac),
				smacs_neg: map(filter_neg(redir.src_mac), m => m.mac),

				raddr: raddrs ? raddrs[0] : null,
				rport: rport
			};

			delete r.ipset;

			for (let e in ipsets) {
				let set_types = map_setmatch(e.set, e.match, proto.name);

				if (!set_types || set_types !== set_types) {
					this.warn_section(data, `references set '${e.set.name}' that cannot be matched here, skipping`);
					return;
				}

				push(r.setmatches ||= [], { ...e.match, name: e.set.name, fields: set_types });
			}

			switch (r.target) {
			case "dnat":
				r.chain = `dstnat_${r.src.zone.name}`;
				r.src.zone.dflags.dnat = true;

				if (!r.raddr)
					r.target = "redirect";

				break;

			case "snat":
				r.chain = `srcnat_${r.dest.zone.name}`;
				r.dest.zone.dflags.snat = true;
				break;
			}

			push(this.state.redirects ||= [], r);
		};

		let to_hostaddr = (a) => {
			let bits = (a.family == 4) ? 32 : 128;

			return {
				family: a.family,
				addr: apply_mask(a.addr, bits),
				bits: bits
			};
		};

		for (let proto in redir.proto) {
			let sip, dip, rip, iip, eip, refip, sport, dport, rport;
			let family = redir.family;

			/* a port set cannot match a protocol without ports; skip the protocol
			   instead of emitting an invalid rule */
			let inapplicable = filter(ipsets, e => (('inet_service' in e.set.types) && proto.name != 'tcp' && proto.name != 'udp'));

			if (length(inapplicable)) {
				this.warn_section(data, `references set '${inapplicable[0].set.name}' with port match which does not apply to protocol '${proto.name}', skipping this protocol`);
				continue;
			}

			if (proto.name == "ipv6-icmp")
				family = 6;

			switch (redir.target) {
			case "dnat":
				sip = subnets_split_af(redir.src_ip);
				dip = subnets_split_af(redir.src_dip);
				rip = subnets_split_af(redir.dest_ip);

				switch (proto.name) {
				case "tcp":
				case "udp":
					sport = redir.src_port;
					dport = redir.src_dport;
					rport = redir.dest_port;
					break;
				}

				break;

			case "snat":
				sip = subnets_split_af(redir.src_ip);
				dip = subnets_split_af(redir.dest_ip);
				rip = subnets_split_af(redir.src_dip);

				switch (proto.name) {
				case "tcp":
				case "udp":
					sport = redir.src_port;
					dport = redir.dest_port;
					rport = redir.src_dport;
					break;
				}

				break;
			}

			family = infer_family(family, [
				map(ipsets, e => e.set), "set match",
				sip, "source IP",
				dip, "destination IP",
				rip, "rewrite IP",
				redir.src?.zone, "source zone",
				redir.dest?.zone, "destination zone",
				redir.helper, "helper match"
			]);

			if (type(family) == "string") {
				this.warn_section(data, `${family}, skipping`);
				continue;
			}

			/* build reflection rules */
			if (redir.target == "dnat" && redir.reflection &&
			    (length(rip[0]) || length(rip[1])) && redir.src?.zone && redir.dest?.zone) {
				let reflection_sets = filter(ipsets, e => {
					let set_types = map_setmatch(e.set, e.match, proto.name);

					/* Only non-inverted destination endpoint sets can supply the
					 * external address selector. Source matches need not apply to
					 * clients in the reflection zone. */
					return !e.match.invert && type(set_types) == "array" &&
						!length(filter(set_types, t =>
							t != "ip daddr" && t != "ip6 daddr" && t != `${proto.name} dport`));
				});

				let refredir = {
					name: `${redir.name} (reflection)`,

					helper: redir.helper,

					// XXX: this likely makes no sense for reflection rules
					//src_mac: redir.src_mac,

					limit: redir.limit,
					limit_burst: redir.limit_burst,

					utc_time: redir.utc_time,
					start_date: redir.start_date,
					stop_date: redir.stop_date,
					start_time: redir.start_time,
					stop_time: redir.stop_time,
					weekdays: redir.weekdays,

					mark: redir.mark
				};

				let eaddrs = length(dip) ? dip : subnets_split_af({ addrs: map(redir.src.zone.related_subnets, to_hostaddr) });
				let rzones = length(redir.reflection_zone) ? redir.reflection_zone : [ redir.dest ];

				for (let rzone in rzones) {
					if (rzone.any) {
						this.warn_section(data, "must not have reflection zone '*', skipping");
						continue;
					}

					if (!is_family(rzone, family)) {
						this.warn_section(data,
							`is restricted to IPv${family} but referenced reflection zone is IPv${rzone.family} only, skipping`);
						continue;
					}

					let iaddrs = subnets_split_af({ addrs: rzone.zone.related_subnets });
					let refaddrs = (redir.reflection_src == "internal") ? iaddrs : eaddrs;

					for (let i = 0; i <= 1; i++) {
						let refsets = filter(reflection_sets, e => {
							let set_types = map_setmatch(e.set, e.match, proto.name);
							return (i ? "ip6 daddr" : "ip daddr") in set_types;
						});
						let ipset_only = length(refsets) && !length(dip);

						if (redir.src.zone[i ? "masq6" : "masq"] && length(rip[i])) {
							let snat_addr = refaddrs[i]?.[0];

							/* For internal reflection sources try to find a suitable candiate IP
							 * among the reflection zone subnets which is within the same subnet
							 * as the original DNAT destination. If we can't find any matching
							 * one then simply take the first candidate. */
							if (redir.reflection_src == "internal") {
								for (let zone_addr in rzone.zone.related_subnets) {
									if (zone_addr.family != rip[i][0].family)
										continue;

									let r = apply_mask(rip[i][0].addr, zone_addr.mask);
									let a = apply_mask(zone_addr.addr, zone_addr.mask);

									if (r != a)
										continue;

									snat_addr = zone_addr;
									break;
								}
							}

							if (!snat_addr) {
								this.warn_section(data, `${redir.reflection_src || "external"} rewrite IP cannot be determined, disabling reflection`);
							}
							else if (!length(iaddrs[i])) {
								this.warn_section(data, "internal address range cannot be determined, disabling reflection");
							}
							else if (!ipset_only && !length(eaddrs[i])) {
								this.warn_section(data, "external address range cannot be determined, disabling reflection");
							}
							else {
								refredir.src = rzone;
								refredir.dest = null;
								refredir.target = "dnat";
								refredir.redirected = false;

								for (let saddrs in subnets_group_by_masking(iaddrs[i]))
									for (let daddrs in subnets_group_by_masking(ipset_only ? null : eaddrs[i]))
										add_rule(i ? 6 : 4, proto, saddrs, daddrs, rip[i], sport, dport, rport, refsets, refredir);

								/* the packets leave through the zone of the server */
								refredir.src = null;
								refredir.dest = redir.dest;
								refredir.target = "snat";

								/* another zone also reaches the server directly, by its own address */
								refredir.redirected = (rzone.zone.name != redir.dest?.zone?.name);

								for (let daddrs in subnets_group_by_masking(map(rip[i], a => is_host(a) ? to_hostaddr(a) : a)))
									for (let saddrs in subnets_group_by_masking(iaddrs[i]))
										add_rule(i ? 6 : 4, proto, saddrs, daddrs, [ to_hostaddr(snat_addr) ], null, rport ? rport : dport, null, null, refredir);
							}
						}
					}
				}
			}

			if (length(rip[0]) > 1 || length(rip[1]) > 1)
				this.warn_section(data, "specifies multiple rewrite addresses, using only first one");

			let has_ip4_addr = length(sip[0]) || length(dip[0]) || length(rip[0]),
			    has_ip6_addr = length(sip[1]) || length(dip[1]) || length(rip[1]),
			    has_any_addr = has_ip4_addr || has_ip6_addr;

			/* check if there's no AF specific bits, in this case we can do an AF agnostic rule */
			if (!family && !has_any_addr) {
				/* for backwards compatibility, treat unspecified family as IPv4 unless user explicitly requested any (0) */
				if (family == null)
					family = 4;

				add_rule(family, proto, [], [], null, sport, dport, rport, ipsets, redir);
			}

			/* we need to emit one or two AF specific rules */
			else {
				if ((!family || family == 4) && (!has_any_addr || has_ip4_addr)) {
					for (let saddrs in subnets_group_by_masking(sip[0]))
						for (let daddrs in subnets_group_by_masking(dip[0]))
							add_rule(4, proto, saddrs, daddrs, rip[0], sport, dport, rport, ipsets, redir);
				}

				if ((!family || family == 6) && (!has_any_addr || has_ip6_addr)) {
					for (let saddrs in subnets_group_by_masking(sip[1]))
						for (let daddrs in subnets_group_by_masking(dip[1]))
							add_rule(6, proto, saddrs, daddrs, rip[1], sport, dport, rport, ipsets, redir);
				}
			}
		}
	},

	parse_nat: function(data) {
		let snat = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			name: [ "string", this.section_id(data[".name"]) ],
			family: [ "family" ],

			src: [ "zone_ref" ],
			device: [ "string" ],

			ipset: [ "setmatch", null, UNSUPPORTED | NARROWING ],

			proto: [ "protocol", "all", PARSE_LIST | FLATTEN_LIST | NO_INVERT ],

			src_ip: [ "network" ],
			src_port: [ "port" ],

			snat_ip: [ "network", null, NO_INVERT ],
			snat_port: [ "port", null, NO_INVERT ],

			dest_ip: [ "network" ],
			dest_port: [ "port" ],

			extra: [ "string", null, UNSUPPORTED | NARROWING ],

			limit: [ "limit" ],
			limit_burst: [ "int" ],

			connlimit_ports: [ "bool" ],

			utc_time: [ "bool" ],
			start_date: [ "date" ],
			stop_date: [ "date" ],
			start_time: [ "time" ],
			stop_time: [ "time" ],
			weekdays: [ "weekdays" ],
			monthdays: [ "monthdays", null, UNSUPPORTED | NARROWING ],

			mark: [ "mark" ],

			counter: [ "bool", "1" ],
			log: [ "string" ],

			target: [ "target", "masquerade" ]
		});

		if (snat === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!snat.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}
		else if (snat.lacks_match) {
			this.warn_section(data, "would match more traffic than configured, skipping");
			return;
		}

		if (!(snat.target in ["accept", "snat", "masquerade", "npt"])) {
			this.warn_section(data, "has invalid target specified, defaulting to masquerade");
			snat.target = "masquerade";
		}

		if (snat.target == "snat" && !snat.snat_ip && !snat.snat_port) {
			this.warn_section(data, "needs either 'snat_ip' or 'snat_port' for target snat, ignoring section");
			return;
		}
		else if (snat.target == "npt" && !snat.src?.zone && !snat.device) {
			this.warn_section(data, "needs either 'src' or 'device' for target npt, ignoring section");
			return;
		}
		else if (snat.target == "npt" && (snat.src_port || snat.dest_port || snat.dest_ip)) {
			this.warn_section(data, "must not use 'src_port', 'dest_port' or 'dest_ip' for target npt, ignoring section");
			return;
		}
		else if (snat.target == "npt" && !npt_prefixes_valid(snat.src_ip, snat.snat_ip)) {
			this.warn_section(data, "needs one prefix of the same family and length in 'src_ip' and 'snat_ip' for target npt, ignoring section");
			return;
		}
		else if (!(snat.target in ["snat", "npt"]) && snat.snat_ip) {
			this.warn_section(data, "must not use 'snat_ip' for non-snat target, ignoring section");
			return;
		}
		else if (snat.target != "snat" && snat.target != "masquerade" && snat.snat_port) {
			this.warn_section(data, "must not use 'snat_port' for non-snat or non-masquerade target, ignoring section");
			return;
		}

		if ((snat.src_port || snat.dest_port) && !ensure_tcpudp(snat.proto)) {
			this.warn_section(data, "specifies ports but no UDP/TCP protocol, ignoring section");
			return;
		}

		if (snat.snat_port && !ensure_tcpudp(snat.proto) &&
		    !length(filter(snat.proto, p => (p.name in [ "icmp", "ipv6-icmp" ])))) {
			this.warn_section(data, "specifies ports but no UDP/TCP/ICMP protocol, ignoring section");
			return;
		}

		if (snat.snat_ip && length(filter(snat.snat_ip.addrs, a => a.bits == -1 || a.invert))) {
			this.warn_section(data, "must not use inversion or non-contiguous masks in 'snat_ip', ignoring section");
			return;
		}

		if (matches_nothing(snat.src_ip) || matches_nothing(snat.dest_ip) || matches_nothing(snat.snat_ip)) {
			this.warn_section(data, "refers to a network without an address, skipping");
			return;
		}

		if (snat.start_date && snat.stop_date && this.timestamp(snat.start_date) > this.timestamp(snat.stop_date)) {
			this.warn_section(data, "has a 'start_date' after its 'stop_date', skipping");
			return;
		}

		if (snat.utc_time && snat.weekdays)
			this.warn_section(data, "matches weekdays in local time, which nft offers no UTC variant of");

		switch (this.parse_bool(snat.log)) {
		case true:
			snat.log = `${snat.name}: `;
			break;

		case false:
			delete snat.log;
		}

		let add_rule = (family, proto, saddrs, daddrs, raddrs, sport, dport, rport, snat) => {
			let n = {
				...snat,

				family: family,
				proto: proto,
				has_addrs: !!(saddrs[0] || saddrs[1] || saddrs[2] || daddrs[0] || daddrs[1] || daddrs[2]),
				has_ports: !!(sport || dport),
				saddrs_pos: map(saddrs[0], this.cidr),
				saddrs_neg: map(saddrs[1], this.cidr),
				saddrs_masked: saddrs[2],
				daddrs_pos: map(daddrs[0], this.cidr),
				daddrs_neg: map(daddrs[1], this.cidr),
				daddrs_masked: daddrs[2],
				sports_pos: map(filter_pos(to_array(sport)), this.port),
				sports_neg: map(filter_neg(to_array(sport)), this.port),
				dports_pos: map(filter_pos(to_array(dport)), this.port),
				dports_neg: map(filter_neg(to_array(dport)), this.port),

				raddr: raddrs ? raddrs[0] : null,
				rport: rport,

				chain: snat.src?.zone ? `srcnat_${snat.src.zone.name}` : "srcnat"
			};

			push(this.state.redirects ||= [], n);
		};

		/* The zone gets the npt flag, not the dnat flag: the dnat flag also
		 * accepts all translated traffic, but the forward rules must decide. */
		let add_npt_rules = (family, proto, internal, external) => {
			let zone = snat.src?.zone;
			let n = { ...snat, family: family, proto: proto, has_addrs: true, has_ports: false };

			if (zone)
				zone.dflags.npt = true;

			push(this.state.redirects ||= [], {
				...n,
				target: "snat",
				saddrs_pos: [ this.cidr(internal) ],
				prefix_map: [ this.cidr(internal), this.cidr(external) ],
				chain: zone ? `srcnat_${zone.name}` : "srcnat"
			}, {
				...n,
				target: "dnat",
				daddrs_pos: [ this.cidr(external) ],
				prefix_map: [ this.cidr(external), this.cidr(internal) ],
				chain: zone ? `dstnat_${zone.name}` : "dstnat"
			});
		};

		for (let proto in snat.proto) {
			let sip, dip, rip, sport, dport, rport;
			let family = snat.family;

			sip = subnets_split_af(snat.src_ip);
			dip = subnets_split_af(snat.dest_ip);
			rip = subnets_split_af(snat.snat_ip);

			switch (proto.name) {
			case "tcp":
			case "udp":
				sport = snat.src_port;
				dport = snat.dest_port;
				rport = snat.snat_port;
				break;

			case "icmp":
				rport = snat.snat_port;
				break;

			case "ipv6-icmp":
				family = 6;
				rport = snat.snat_port;
				break;
			}

			if (length(rip[0]) > 1 || length(rip[1]) > 1)
				this.warn_section(data, "specifies multiple rewrite addresses, using only first one");

			family = infer_family(family, [
				sip, "source IP",
				dip, "destination IP",
				rip, "rewrite IP",
				snat.src?.zone, "source zone"
			]);

			if (type(family) == "string") {
				this.warn_section(data, `${family}, skipping`);
				continue;
			}

			if (snat.src?.zone)
				snat.src.zone.dflags.snat = true;

			/* if no family was configured, infer target family from IP addresses */
			if (family === null) {
				if ((length(sip[0]) || length(dip[0]) || length(rip[0])) && !length(sip[1]) && !length(dip[1]) && !length(rip[1]))
					family = 4;
				else if ((length(sip[1]) || length(dip[1]) || length(rip[1])) && !length(sip[0]) && !length(dip[0]) && !length(rip[0]))
					family = 6;
				else
					family = 4; /* default to IPv4 only for backwards compatibility, unless an explict family any was configured */
			}

			if (snat.target == "npt") {
				let af = (family == 6) ? 1 : 0;

				add_npt_rules(family, proto, sip[af][0], rip[af][0]);
			}

			/* check if there's no AF specific bits, in this case we can do an AF agnostic rule */
			else if (!family && !length(sip[0]) && !length(sip[1]) && !length(dip[0]) && !length(dip[1]) && !length(rip[0]) && !length(rip[1])) {
				add_rule(0, proto, [], [], null, sport, dport, rport, snat);
			}

			/* we need to emit one or two AF specific rules */
			else {
				if (family == 0 || family == 4)
					for (let saddr in subnets_group_by_masking(sip[0]))
						for (let daddr in subnets_group_by_masking(dip[0]))
							add_rule(4, proto, saddr, daddr, rip[0], sport, dport, rport, snat);

				if (family == 0 || family == 6)
					for (let saddr in subnets_group_by_masking(sip[1]))
						for (let daddr in subnets_group_by_masking(dip[1]))
							add_rule(6, proto, saddr, daddr, rip[1], sport, dport, rport, snat);
			}
		}
	},

	parse_include: function(data) {
		let inc = this.parse_options(data, {
			enabled: [ "bool", "1" ],

			path: [ "string", null, REQUIRED ],
			type: [ "includetype", "script" ],

			fw4_compatible: [ "bool", data.path != "/etc/firewall.user" ],

			family: [ "family", null, UNSUPPORTED ],
			reload: [ "bool", null, UNSUPPORTED ],

			position: [ "includeposition" ],
			chain: [ "identifier" ]
		});

		if (inc === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!inc.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}

		if (inc.type == "script" && !inc.fw4_compatible) {
			this.warn_section(data, "is not marked as compatible with fw4, ignoring section");
			this.warn_section(data, "requires 'option fw4_compatible 1' to be considered compatible");
			return;
		}

		for (let opt in [ "table", "chain", "position" ]) {
			if (inc.type != "nftables" && inc[opt]) {
				this.warn_section(data, `must not specify '${opt}' for non-nftables includes, ignoring section`);
				return;
			}
		}

		switch (inc.position ??= 'table-append') {
		case 'ruleset-prepend':
		case 'ruleset-append':
		case 'table-prepend':
		case 'table-append':
			if (inc.chain)
				this.warn_section(data, `specifies 'chain' which has no effect for position ${inc.position}`);

			delete inc.chain;
			break;

		case 'chain-prepend':
		case 'chain-append':
			if (!inc.chain) {
				this.warn_section(data, `must specify 'chain' for position ${inc.position}, ignoring section`);
				return;
			}

			break;
		}

		let path = fs.readlink(inc.path) ?? inc.path;

		if (!fs.access(path)) {
			this.warn_section(data, `specifies unreachable path '${path}', ignoring section`);
			return;
		}

		if (!data['.name'])
			this.warn(`Automatically including '${path}'`);

		if (inc.type == "nftables" && inc.chain)
			this.require_chain(inc.chain);

		push(this.state.includes ||= [], { ...inc, path });
	},

	parse_ipset: function(data) {
		let ipset = this.parse_options(data, {
			enabled: [ "bool", "1" ],
			reload_set: [ "bool" ],
			counters: [ "bool" ],
			comment: [ "string" ],

			name: [ "identifier", null, REQUIRED ],
			family: [ "family" ],

			storage: [ "string", null, UNSUPPORTED ],
			match: [ "ipsettype", null, PARSE_LIST ],

			iprange: [ "string", null, UNSUPPORTED ],
			portrange: [ "string", null, UNSUPPORTED ],

			netmask: [ "int", null, UNSUPPORTED ],
			maxelem: [ "int" ],
			hashsize: [ "int", null, UNSUPPORTED ],
			timeout: [ "int", "-1" ],

			external: [ "string", null, UNSUPPORTED ],

			entry: [ "string", null, PARSE_LIST ],
			loadfile: [ "string" ]
		});

		if (ipset === false) {
			this.warn_section(data, "skipped due to invalid options");
			return;
		}
		else if (!ipset.enabled) {
			this.warn_section(data, "is disabled, ignoring section");
			return;
		}

		if (!length(ipset.match)) {
			this.warn_section(data, "has no datatypes assigned");
			return;
		}

		let dirs = map(ipset.match, m => m[0]),
		    types = map(ipset.match, m => m[1]),
		    interval = false;

		/* a MAC address belongs to a host with either family */
		ipset.family ??= length(filter(types, t => t != "mac")) ? 4 : 0;

		if (("ip" in types || "net" in types) && ipset.family == 0) {
			this.warn_section(data, "must not specify family 'any' when matching type 'ip' or 'net'");
			return;
		}

		if ("set" in types) {
			this.warn_section(data, "match type 'set' is not supported");
			return;
		}

		if ("net" in types) {
			if (this.kernel < 0x05060000) {
				this.warn_section(data, "match type 'net' requires kernel 5.6 or later");
				return;
			}

			interval = true;
		}

		/* like ipset, take a prefix or range in a set of addresses for all of them */
		if (("ip" in types || "mac" in types) && !interval) {
			let entries = [ ...(ipset.entry ?? []) ];
			let file = ipset.loadfile ? fs.readfile(ipset.loadfile) : null;

			if (file)
				push(entries, ...filter(split(file, "\n"), line => ord(line) != 35));

			for (let entry in entries) {
				if (this.is_interval_entry(trim(entry), types)) {
					interval = !this.is_filled_by_rule(ipset.name);
					break;
				}
			}
		}

		let s = {
			...ipset,

			fw4types: types,

			types: map(types, (t) => {
				switch (t) {
				case 'ip':
				case 'net':
					return (ipset.family == 4) ? 'ipv4_addr' : 'ipv6_addr';

				case 'mac':
					return 'ether_addr';

				case 'port':
					return 'inet_service';
				}
			}),

			directions: dirs,
			interval: interval
		};

		if (s.interval)
			push(s.flags ??= [], 'interval');

		if (s.timeout >= 0)
			push(s.flags ??= [], 'timeout');

		s.entries = filter(map(ipset.entry, (e) => {
			let v = this.parse_ipsetentry(e, s);

			if (!v)
				this.warn_section(data, `ignoring invalid ipset entry '${e}'`);

			return v;
		}), (e) => (e != null));

		push(this.state.ipsets ||= [], s);
	}
};
