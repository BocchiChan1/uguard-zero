(function uGuardOptions() {
  "use strict";

  const summaryGrid = document.getElementById("summaryGrid");
  const rulesetRows = document.getElementById("rulesetRows");
  const txtCustomNet = document.getElementById("txtCustomNet");
  const txtAllowlist = document.getElementById("txtAllowlist");
  const cosmeticBox = document.getElementById("customCosmeticList");
  const saveMsg = document.getElementById("saveMsg");

  async function sendBg(payload) {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await chrome.runtime.sendMessage(payload);
        if (res && typeof res === "object") return res;
      } catch {
        // Retry once on MV3 service worker cold wake
      }
      if (attempt === 0) await new Promise((r) => setTimeout(r, 120));
    }
    return null;
  }

  function flash(text) {
    saveMsg.textContent = text;
    setTimeout(() => { if (saveMsg.textContent === text) saveMsg.textContent = ""; }, 2500);
  }

  function renderCosmeticMap(map) {
    cosmeticBox.innerHTML = "";
    const entries = Object.entries(map || {});
    if (entries.length === 0) {
      cosmeticBox.textContent = "(저장된 피커 규칙 없음 — 팝업의 '영구 피커'로 추가 가능)";
      return;
    }
    for (const [host, sels] of entries) {
      for (const s of sels) {
        const div = document.createElement("div");
        div.textContent = `${host}##${s}`;
        cosmeticBox.appendChild(div);
      }
    }
  }

  async function init() {
    try {
      const resp = await fetch(chrome.runtime.getURL("rulesets/manifest-stats.json"));
      if (resp.ok) {
        const st = await resp.json();
        const kpis = [
          [Number(st.total_raw_input_rules).toLocaleString(), "원본 통합 규칙 (uBO+AdGuard)"],
          [Number(st.total_compiled_dnr_rules).toLocaleString(), "압축 MV3 규칙 (30,000 한도 내)"],
          [Number(st.total_unique_folded_blocked_domains).toLocaleString(), "차단 도메인 (중복 제거)"],
          ["0 건", "외부 서버 전송 엔드포인트"]
        ];
        summaryGrid.innerHTML = "";
        for (const [v, k] of kpis) {
          const card = document.createElement("div");
          card.className = "kpi";
          const vEl = document.createElement("div");
          vEl.className = "v";
          vEl.textContent = v;
          const kEl = document.createElement("div");
          kEl.className = "k";
          kEl.textContent = k;
          card.append(vEl, kEl);
          summaryGrid.appendChild(card);
        }

        rulesetRows.innerHTML = "";
        for (const rs of st.rulesets || []) {
          const tr = document.createElement("tr");
          const cells = [
            rs.ruleset,
            Number(rs.raw_input_rules).toLocaleString(),
            Number(rs.compiled_dnr_rules).toLocaleString(),
            Number(rs.unique_folded_block_domains).toLocaleString(),
            `${rs.compression_ratio}x`,
            `${rs.file_kb} KB`
          ];
          for (const c of cells) {
            const td = document.createElement("td");
            td.textContent = c;
            tr.appendChild(td);
          }
          rulesetRows.appendChild(tr);
        }
      }
    } catch {
      // ignore
    }

    const res = await sendBg({ type: "UGUARD_GET_STATE" });
    if (res?.ok && res.state) {
      txtCustomNet.value = res.state.customNetworkRules || "";
      txtAllowlist.value = (res.state.allowlistedHosts || []).join("\n");
      renderCosmeticMap(res.state.customCosmeticRules);
    }

    document.getElementById("btnSaveNet").addEventListener("click", async () => {
      const r = await sendBg({
        type: "UGUARD_UPDATE_STATE",
        patch: { customNetworkRules: txtCustomNet.value }
      });
      flash(r?.ok ? "커스텀 네트워크 규칙이 MV3 엔진에 즉시 반영되었습니다." : "저장 실패");
    });

    document.getElementById("btnSaveAllow").addEventListener("click", async () => {
      const hosts = txtAllowlist.value
        .split(/\r?\n/)
        .map((x) => x.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "").replace(/^www\./, ""))
        .filter(Boolean);
      const r = await sendBg({
        type: "UGUARD_UPDATE_STATE",
        patch: { allowlistedHosts: [...new Set(hosts)] }
      });
      flash(r?.ok ? `허용 사이트 ${hosts.length}건 저장 완료` : "저장 실패");
    });

    document.getElementById("btnClearCosmetic").addEventListener("click", async () => {
      const r = await sendBg({
        type: "UGUARD_UPDATE_STATE",
        patch: { customCosmeticRules: {} }
      });
      if (r?.ok) {
        renderCosmeticMap({});
        flash("영구 피커 규칙을 초기화했습니다.");
      }
    });
  }

  init();
})();
