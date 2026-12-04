/* PacketLab viewer.
 *
 * The server sends one JSON payload per scenario: steps, raw hex, and the
 * layer tree with byte offsets. Everything on screen is built from that. The
 * only truth is the hex string; the tree is its explanation.
 */
(function () {
  "use strict";

  const NS = "http://www.w3.org/2000/svg";
  const LAYER_KEY = {
    "Ethernet II": "eth",
    "Address Resolution Protocol": "arp",
    "Internet Protocol version 4": "ipv4",
    "User Datagram Protocol": "udp",
    "Transmission Control Protocol": "tcp",
    "Dynamic Host Configuration Protocol": "dhcp",
    "Ethernet padding": "padding",
    "Trailing bytes": "other",
  };
  const LAYER_LABEL = {
    eth: "Ethernet", arp: "ARP", ipv4: "IPv4", udp: "UDP",
    tcp: "TCP", dhcp: "DHCP", padding: "padding", other: "other",
  };

  const state = { list: [], scen: null, step: 0, timer: null, pinned: null, ranges: [] };

  const $ = (id) => document.getElementById(id);
  const keyFor = (name) => LAYER_KEY[name] || "other";

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(NS, tag);
    for (const [name, value] of Object.entries(attrs || {})) node.setAttribute(name, String(value));
    return node;
  }

  function clip(text, max) {
    return text.length > max ? text.slice(0, max - 1) + "\u2026" : text;
  }

  async function api(path) {
    const res = await fetch(path, { headers: { Accept: "application/json" } });
    if (!res.ok) {
      let detail = "HTTP " + res.status;
      try {
        const body = await res.json();
        if (body && body.error) detail = body.error;
      } catch (_err) {
        /* keep the status code */
      }
      throw new Error(detail);
    }
    return res.json();
  }

  /* ------------------------------------------------------------- chrome */

  function buildPickers() {
    const select = $("scenario");
    const nav = $("scenario-list");
    select.replaceChildren();
    nav.replaceChildren();

    state.list.forEach((item) => {
      const option = el("option", "", item.title);
      option.value = item.id;
      select.appendChild(option);

      const btn = el("button", "scenario-btn");
      btn.type = "button";
      btn.dataset.id = item.id;
      btn.setAttribute("aria-current", "false");
      btn.append(el("span", "", item.title), el("small", "", item.steps + " steps"));
      btn.addEventListener("click", () => load(item.id).catch(fail));
      nav.appendChild(btn);
    });

    select.addEventListener("change", () => load(select.value).catch(fail));
  }

  function fail(err) {
    $("title").textContent = "Could not load that scenario";
    $("summary").textContent = String(err.message || err);
  }

  function renderHints(hints) {
    const list = $("hints");
    list.replaceChildren();
    hints.forEach((hint) => list.appendChild(el("li", "", hint)));
  }

  /* ------------------------------------------------------------ loading */

  async function load(id) {
    const scen = await api("/api/scenario/" + encodeURIComponent(id));
    stop();
    state.scen = scen;
    state.step = 0;
    state.pinned = null;
    history.replaceState(null, "", "#" + scen.id);
    document.title = scen.title + " \u00b7 PacketLab";

    $("title").textContent = scen.title;
    $("summary").textContent = scen.summary;
    $("pcap").href = "/api/scenario/" + encodeURIComponent(scen.id) + "/pcap";
    $("pcap").setAttribute("download", scen.id + ".pcap");
    $("scenario").value = scen.id;
    document.querySelectorAll(".scenario-btn").forEach((btn) => {
      btn.setAttribute("aria-current", btn.dataset.id === scen.id ? "true" : "false");
    });

    renderHints(scen.hints);
    renderLadder();
    select(0);
  }

  /* ------------------------------------------------------------- ladder */

  function actorIndex(id) {
    return state.scen.actors.findIndex((actor) => actor.id === id);
  }

  function frameLayerKey(step) {
    for (let i = step.layers.length - 1; i >= 0; i -= 1) {
      const key = keyFor(step.layers[i].name);
      if (key !== "padding" && key !== "other") return key;
    }
    return step.layers.length ? "other" : "other";
  }

  function renderLadder() {
    const scen = state.scen;
    const ladder = $("ladder");
    ladder.replaceChildren();

    const width = 880;
    const rowH = 86;
    const top = 108;
    const height = top + scen.steps.length * rowH + 26;
    ladder.setAttribute("viewBox", "0 0 " + width + " " + height);
    ladder.setAttribute("aria-label", "Frame exchange for " + scen.title);

    const actors = scen.actors;
    const margin = 150;
    const xs = actors.map((_a, i) =>
      actors.length === 1 ? width / 2 : margin + (i * (width - margin * 2)) / (actors.length - 1)
    );
    const railX = width - 48;
    const hasBroadcast = scen.steps.some((step) => step.dst === "broadcast");

    actors.forEach((actor, i) => {
      const x = xs[i];
      ladder.appendChild(svgEl("line", {
        class: "lifeline", x1: x, y1: 72, x2: x, y2: height - 18,
      }));
      ladder.appendChild(svgEl("rect", {
        class: "actor-box", x: x - 108, y: 16, width: 216, height: 54, rx: 10,
      }));
      const name = svgEl("text", { class: "actor-name", x, y: 38, "text-anchor": "middle" });
      name.textContent = actor.name;
      ladder.appendChild(name);
      const detail = svgEl("text", { class: "actor-detail", x, y: 57, "text-anchor": "middle" });
      detail.textContent = clip(actor.detail, 32);
      ladder.appendChild(detail);
    });

    if (hasBroadcast) {
      ladder.appendChild(svgEl("line", {
        class: "rail", x1: railX, y1: 72, x2: railX, y2: height - 18,
      }));
      const label = svgEl("text", {
        class: "rail-label", x: railX + 14, y: height - 30,
        transform: "rotate(-90 " + (railX + 14) + " " + (height - 30) + ")",
        "text-anchor": "start",
      });
      label.textContent = "every host on the segment";
      ladder.appendChild(label);
    }

    scen.steps.forEach((step, index) => {
      const y = top + index * rowH;
      const group = svgEl("g", {
        class: "step", "data-index": index, "data-layer": frameLayerKey(step),
        tabindex: "0", role: "button",
      });
      group.setAttribute("aria-label", "Step " + (index + 1) + ": " + step.label);

      group.appendChild(svgEl("circle", { class: "badge", cx: 26, cy: y, r: 12 }));
      const number = svgEl("text", {
        class: "badge-text", x: 26, y: y + 4, "text-anchor": "middle",
      });
      number.textContent = String(index + 1);
      group.appendChild(number);

      const when = svgEl("text", { class: "when", x: 26, y: y + 30, "text-anchor": "middle" });
      when.textContent = step.t.toFixed(3) + "s";
      group.appendChild(when);

      const srcIdx = Math.max(0, actorIndex(step.src));
      const x1 = xs[srcIdx];

      if (step.length) {
        const broadcast = step.dst === "broadcast";
        const dstIdx = broadcast ? -1 : Math.max(0, actorIndex(step.dst));
        const x2 = broadcast ? railX : xs[dstIdx];

        const wire = svgEl("line", {
          class: "wire" + (broadcast ? " broadcast" : ""),
          x1, y1: y, x2, y2: y,
        });
        group.appendChild(wire);

        const dir = x2 >= x1 ? 1 : -1;
        group.appendChild(svgEl("polygon", {
          class: "dot",
          points: [
            x2 + "," + y,
            (x2 - 9 * dir) + "," + (y - 4.5),
            (x2 - 9 * dir) + "," + (y + 4.5),
          ].join(" "),
        }));

        const label = svgEl("text", {
          class: "label", x: (x1 + x2) / 2, y: y - 10, "text-anchor": "middle",
        });
        label.textContent = clip(step.label, 58);
        group.appendChild(label);
      } else {
        group.appendChild(svgEl("line", {
          class: "no-frame", x1: 40, y1: y, x2: x1, y2: y,
        }));
        group.appendChild(svgEl("circle", { class: "dot", cx: x1, cy: y, r: 3.5 }));
        const label = svgEl("text", {
          class: "label", x: (40 + x1) / 2, y: y - 10, "text-anchor": "middle",
        });
        label.textContent = clip(step.label, 58);
        group.appendChild(label);
      }

      group.addEventListener("click", () => select(index));
      group.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          select(index);
        }
      });
      ladder.appendChild(group);
    });
  }

  /* ------------------------------------------------------------- step */

  function select(index) {
    if (!state.scen) return;
    const steps = state.scen.steps;
    const next = Math.max(0, Math.min(steps.length - 1, index));
    state.step = next;
    state.pinned = null;

    document.querySelectorAll("#ladder .step").forEach((node) => {
      const on = Number(node.dataset.index) === next;
      node.classList.toggle("is-current", on);
      node.setAttribute("aria-pressed", on ? "true" : "false");
    });

    const step = steps[next];
    $("counter").textContent = "Step " + (next + 1) + " of " + steps.length +
      " \u00b7 t = " + step.t.toFixed(6) + " s";
    $("size").textContent = step.length ? step.length + " bytes on the wire" : "no frame";
    $("step-label").textContent = step.label;
    $("step-note").textContent = step.note;
    $("prev").disabled = next === 0;
    $("next").disabled = next === steps.length - 1;
    $("hex-hint").textContent = step.length ? "hover a field to see its bytes" : "";

    renderHex(step);
    renderLegend(step);
    renderTree(step.layers);
  }

  function renderLegend(step) {
    const box = $("legend");
    box.replaceChildren();
    const seen = [];
    step.layers.forEach((layer) => {
      const key = keyFor(layer.name);
      if (!seen.includes(key)) seen.push(key);
    });
    seen.forEach((key) => {
      const chip = el("span", "chip", LAYER_LABEL[key] || key);
      chip.dataset.layer = key;
      box.appendChild(chip);
    });
  }

  function renderHex(step) {
    const box = $("hex");
    box.replaceChildren();
    box.classList.remove("has-focus");
    if (!step.length) {
      box.appendChild(el("p", "empty", "This step is an explanation; no frame is sent."));
      return;
    }
    const bytes = step.hex.split(" ");
    const layerOf = new Array(bytes.length).fill("other");
    step.layers.forEach((layer) => {
      const key = keyFor(layer.name);
      for (let off = layer.offset; off < layer.offset + layer.length && off < bytes.length; off += 1) {
        layerOf[off] = key;
      }
    });

    for (let start = 0; start < bytes.length; start += 16) {
      const end = Math.min(start + 16, bytes.length);
      const row = el("div", "hex-row");
      row.appendChild(el("span", "off", start.toString(16).padStart(4, "0")));

      const cells = el("div", "bytes");
      const ascii = [];
      for (let off = start; off < end; off += 1) {
        const byte = el("span", "byte layer-" + layerOf[off], bytes[off]);
        byte.dataset.offset = off;
        cells.appendChild(byte);
        const value = parseInt(bytes[off], 16);
        ascii.push(value >= 32 && value < 127 ? String.fromCharCode(value) : ".");
      }
      row.append(cells, el("span", "ascii", ascii.join("")));
      box.appendChild(row);
    }
  }

  function showRange(start, size) {
    const hex = $("hex");
    const active = Boolean(size) && hex.querySelector(".byte") !== null;
    hex.classList.toggle("has-focus", active);
    hex.querySelectorAll(".byte").forEach((node) => {
      const off = Number(node.dataset.offset);
      node.classList.toggle("hl", active && off >= start && off < start + size);
    });
  }

  function clearRange() {
    if (state.pinned) {
      showRange(state.pinned.start, state.pinned.size);
      return;
    }
    $("hex").classList.remove("has-focus");
    $("hex").querySelectorAll(".byte.hl").forEach((node) => node.classList.remove("hl"));
  }

  function pin(field, row) {
    if (state.pinned && state.pinned.start === field.offset && state.pinned.size === field.size) {
      state.pinned = null;
      document.querySelectorAll(".field-row.is-active").forEach((node) => node.classList.remove("is-active"));
      clearRange();
      return;
    }
    state.pinned = { start: field.offset, size: field.size };
    document.querySelectorAll(".field-row.is-active").forEach((node) => node.classList.remove("is-active"));
    row.classList.add("is-active");
    showRange(field.offset, field.size);
  }

  function renderTree(layers) {
    const tree = $("tree");
    tree.replaceChildren();
    state.ranges = [];
    if (!layers.length) {
      tree.appendChild(el("p", "empty", "No decoded layers in this step."));
      return;
    }

    layers.forEach((layer) => {
      const details = el("details", "layer-group");
      details.open = true;
      details.dataset.layer = keyFor(layer.name);

      const summary = document.createElement("summary");
      summary.append(el("span", "", layer.name), el("span", "len", layer.length + " bytes"));
      details.appendChild(summary);
      if (layer.note) details.appendChild(el("p", "layer-note", layer.note));

      layer.fields.forEach((field) => {
        const row = el("div", "field-row");
        row.tabIndex = 0;
        row.setAttribute("role", "button");
        row.append(
          el("span", "field-name", field.name),
          el("span", "field-value", field.value),
          el("span", "field-loc", field.offset + "\u2013" + (field.offset + field.size - 1))
        );
        row.addEventListener("mouseenter", () => {
          if (!state.pinned) showRange(field.offset, field.size);
        });
        row.addEventListener("click", () => pin(field, row));
        row.addEventListener("keydown", (ev) => {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            pin(field, row);
          }
        });
        details.appendChild(row);
        state.ranges.push({ row, start: field.offset, size: field.size });
      });

      tree.appendChild(details);
    });
  }

  /* --------------------------------------------------------- transport */

  function stop() {
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
    }
    const play = $("play");
    play.textContent = "Play";
    play.setAttribute("aria-pressed", "false");
  }

  function toggle() {
    if (state.timer) {
      stop();
      return;
    }
    if (!state.scen) return;
    if (state.step >= state.scen.steps.length - 1) select(0);
    const play = $("play");
    play.textContent = "Pause";
    play.setAttribute("aria-pressed", "true");
    state.timer = setInterval(() => {
      if (state.step >= state.scen.steps.length - 1) {
        stop();
        return;
      }
      select(state.step + 1);
    }, 1400);
  }

  /* -------------------------------------------------------------- boot */

  function bind() {
    $("prev").addEventListener("click", () => select(state.step - 1));
    $("next").addEventListener("click", () => select(state.step + 1));
    $("play").addEventListener("click", toggle);

    $("hex").addEventListener("mouseover", (ev) => {
      const byte = ev.target.closest(".byte");
      if (!byte || state.pinned) return;
      const off = Number(byte.dataset.offset);
      state.ranges.forEach((range) => {
        range.row.classList.toggle("is-active", off >= range.start && off < range.start + range.size);
      });
      showRange(off, 1);
    });
    $("hex").addEventListener("mouseleave", () => {
      state.ranges.forEach((range) => range.row.classList.remove("is-active"));
      clearRange();
    });
    $("tree").addEventListener("mouseleave", () => {
      if (!state.pinned) clearRange();
    });

    window.addEventListener("keydown", (ev) => {
      const tag = (ev.target.tagName || "").toLowerCase();
      if (tag === "select" || tag === "input" || tag === "textarea") return;
      if (ev.key === "ArrowRight") {
        ev.preventDefault();
        select(state.step + 1);
      } else if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        select(state.step - 1);
      } else if (ev.key === " ") {
        ev.preventDefault();
        toggle();
      }
    });

    window.addEventListener("hashchange", () => {
      const id = location.hash.replace(/^#\/?/, "");
      if (id && (!state.scen || id !== state.scen.id)) load(id).catch(fail);
    });
  }

  async function boot() {
    bind();
    try {
      const data = await api("/api/scenarios");
      state.list = data.scenarios || [];
      buildPickers();
      const wanted = location.hash.replace(/^#\/?/, "");
      const first = state.list.some((s) => s.id === wanted) ? wanted : (state.list[0] || {}).id;
      if (first) await load(first);
      const health = await api("/api/health");
      $("version").textContent = "v" + health.version;
    } catch (err) {
      fail(err);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
