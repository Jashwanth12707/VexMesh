// Renders the Ubuntu Security Publisher's fixture catalog and mounts the official
// Agentic Web browser runtime so the publisher can also be inspected directly.
import { getPublisherInfo } from "./js/ubuntu-evidence.js";

function renderCatalog() {
  const info = getPublisherInfo();
  const networkEl = document.querySelector("#network-url");
  if (networkEl) {
    networkEl.textContent = `${location.origin}/ubuntu_security_publisher`;
  }
  const tbody = document.querySelector("#fixture-rows");
  if (!tbody) return;
  tbody.innerHTML = "";
  for (const item of info.supportedFixtures) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono">${item.cve}</td>
      <td class="mono">${item.advisoryId}</td>
      <td class="mono">${item.packages.join(", ")}</td>
      <td>${item.ubuntuRelease}</td>
      <td class="mono">${item.fixedVersion}</td>
      <td><a href="${item.sourceUrl}" target="_blank" rel="noreferrer">${item.advisoryId}</a></td>
    `;
    tbody.append(tr);
  }
}

async function startRuntime() {
  const status = document.querySelector("#assistant-status");
  const siteBase = new URL("./", import.meta.url).href;
  try {
    const { boot } = await import("./runtime/index.js");
    const booted = await boot("#agent-app", {
      originUrl: siteBase,
      sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
    });
    const needsKey =
      !booted.engine.mockLLM &&
      !booted.engine.publisherFundedLLM &&
      (!booted.engine.byokKey || booted.engine.byokKey === "demo");
    if (status) {
      status.textContent = needsKey
        ? "Runtime loaded. Enter an AI provider key in AI model settings below to chat directly with this publisher (not required for cross-origin bridge queries from the Hub)."
        : "Ubuntu Security Publisher assistant ready.";
    }
  } catch (error) {
    if (status) {
      status.textContent = `Runtime could not load: ${error?.message || error}`;
    }
    console.error("Ubuntu publisher runtime failed to load", error);
  }
}

renderCatalog();
startRuntime();
