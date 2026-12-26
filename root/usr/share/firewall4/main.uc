{%

let fw4 = require("fw4");

function read_state() {
	let state = fw4.read_state();

	if (!state) {
		warn("Unable to read firewall state - do you need to start the firewall?\n");
		exit(1);
	}

	return state;
}

function reload_sets() {
	let state = read_state(),
	    sets = fw4.check_set_types();

	for (let set in state.ipsets) {
		if (!set.loadfile && !length(set.entries))
			continue;

		if (!exists(sets, set.name)) {
			warn(`Named set '${set.name}' does not exist - do you need to restart the firewall?\n`);
			continue;
		}
		else if (fw4.concat(sets[set.name]) != fw4.concat(set.types)) {
			warn(`Named set '${set.name}' has a different type - want '${fw4.concat(set.types)}' but is '${fw4.concat(sets[set.name])}' - do you need to restart the firewall?\n`);
			continue;
		}

		let first = true;
		let printer = (entry) => {
			if (first) {
				print(`add element inet fw4 ${set.name} {\n`);
				first = false;
			}

			print(`	${join(" . ", entry)},\n`);
		};

		print(`flush set inet fw4 ${set.name}\n`);

		map(set.entries, printer);

		if (set.loadfile)
			fw4.parse_setfile(set, printer);

		if (!first)
			print("}\n\n");
	}
}

function render_ruleset(use_statefile) {
	fw4.load(use_statefile);

	let ruleset = render("templates/ruleset.uc", { fw4, type, exists, length, include });

	return getenv("NO_DEVICES") ? fw4.strip_flowtable_devices(ruleset) : ruleset;
}

function load_ruleset() {
	let ruleset = render_ruleset(true);

	fw4.save_ruleset(ruleset);
	print(ruleset);
}

function refresh(reload) {
	// Render what a reload would load and compare it with what the
	// last one did load. sbin/fw4 has compared the table in the kernel
	// with the one that this load left behind.
	let ruleset = render_ruleset(false);
	let same = !+getenv("CHANGED") && fw4.is_loaded_ruleset(ruleset);
	let update = fw4.flowtable_update(ruleset);
	let removal = length(update.removed)
		? `delete flowtable inet fw4 ft {\n	devices = ${fw4.set(update.removed, true)};\n}\n`
		: "";

	if (reload && !same) {
		fw4.write_state();
		fw4.save_ruleset(ruleset);

		// The ruleset declares the flowtable with all its devices, which
		// adds the missing ones to the loaded flowtable and keeps the
		// flows in it. Only the hardware offload flag needs a new one.
		print(fw4.replace_flowtable_deletes(ruleset, update.keep ? removal : null));

		return 2;
	}

	// The comparison leaves out the devices of the flowtable. They are
	// brought up to date in place even if a reload is due or cannot be
	// ruled out, as with includes: the refresh after a wireless
	// configuration round is all that adds a late access point.
	print(removal);

	// an update replaces the flags of the flowtable, so repeat the ones
	// it was loaded with
	if (length(update.added)) {
		print("add flowtable inet fw4 ft {\n");
		print(`	devices = ${fw4.set(update.added, true)};\n`);

		if (update.counter)
			print("	counter;\n");

		if (update.offload)
			print("	flags offload;\n");

		print("}\n");
	}

	return same ? 0 : 1;
}

function print_fallback() {
	// The zones are read ahead of the rules, so they are there even if
	// an exception in a later section is what broke the ruleset.
	try {
		fw4.load(false);
	}
	catch (e) {
		warn(`${e}\n`);
	}

	// the hotplug script and a reload need it, and that exception kept
	// the load of the ruleset from writing it
	fw4.write_state();

	for (let zone in fw4.zones()) {
		for (let rule in zone.match_rules) {
			// one rule per device, as sbin/fw4 leaves out what nft refuses
			for (let dev in rule.devices_pos ?? [ null ]) {
				// nft refuses more than 15 characters with the "*", and
				// no interface has a longer name
				if (length(dev) > 15)
					dev = rtrim(dev, "*");

				if (length(dev) > 15)
					continue;

				include("templates/zone-fallback.uc", {
					fw4, zone,
					rule: { ...rule, devices_pos: dev ? [ dev ] : null }
				});
			}
		}
	}
}

function lookup_network(net) {
	let state = read_state();

	for (let zone in state.zones) {
		for (let network in (zone.network || [])) {
			if (network.device == net) {
				print(zone.name, "\n");
				exit(0);
			}
		}
	}

	exit(1);
}

function lookup_device(dev) {
	let state = read_state();

	for (let zone in state.zones) {
		for (let rule in (zone.match_rules || [])) {
			if (dev in rule.devices_pos) {
				print(zone.name, "\n");
				exit(0);
			}
		}
	}

	exit(1);
}

function lookup_zone(name, dev) {
	let state = read_state();

	for (let zone in state.zones) {
		if (zone.name == name) {
			let devices = [];
			map(zone.match_rules, (r) => push(devices, ...(r.devices_pos || [])));

			if (dev) {
				if (dev in devices) {
					print(dev, "\n");
					exit(0);
				}

				exit(1);
			}

			if (length(devices))
				print(join("\n", devices), "\n");

			exit(0);
		}
	}

	exit(1);
}

function run_includes() {
	let state = read_state(),
	    paths = [];

	for (let inc in state.includes) {
		if (inc.type != 'script')
			continue;

		let path = replace(inc.path, "'", "'\\''");
		let rc = system([
			'sh', '-c',
			`exec 1000>&-; config() { echo "You cannot use UCI in firewall includes!" >&2; exit 1; }; . '${path}'`
		], 30000);

		if (rc != 0)
			warn(`Include '${inc.path}' failed with exit code ${rc}\n`);
	}
}


switch (getenv("ACTION")) {
case "start":
	return load_ruleset();

case "print":
	return print(render_ruleset(false));

case "refresh":
	return exit(refresh(false));

case "update":
	return exit(refresh(true));

case "fallback":
	return print_fallback();

case "reload-sets":
	return reload_sets();

case "network":
	return lookup_network(getenv("OBJECT"));

case "device":
	return lookup_device(getenv("OBJECT"));

case "zone":
	return lookup_zone(getenv("OBJECT"), getenv("DEVICE"));

case "includes":
	return run_includes();
}
