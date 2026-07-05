const REPORTS_KEY = "scamshield_reports_v1";

const seedReports = [
  { value: "+357 77 777777", type: "phone", note: "Repeated fake bank verification calls", addedAt: Date.now() - 1000 * 60 * 60 * 5 },
  { value: "secure-bank-verify.tk", type: "link", note: "Fake bank login page", addedAt: Date.now() - 1000 * 60 * 60 * 20 },
];

function loadReports() {
  const raw = localStorage.getItem(REPORTS_KEY);
  if (!raw) {
    localStorage.setItem(REPORTS_KEY, JSON.stringify(seedReports));
    return [...seedReports];
  }
  try { return JSON.parse(raw); } catch (e) { return [...seedReports]; }
}
function saveReports(reports) {
  localStorage.setItem(REPORTS_KEY, JSON.stringify(reports));
}
let reports = loadReports();

// ---------- Tabs ----------
document.getElementById("tabs").addEventListener("click", (e) => {
  const btn = e.target.closest(".tab");
  if (!btn) return;
  document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
  btn.classList.add("active");
  ["message", "link", "phone", "qr"].forEach((name) => {
    document.getElementById("panel-" + name).hidden = name !== btn.dataset.tab;
  });
});

// ---------- Shared scoring helpers ----------
const URGENCY_WORDS = ["act now", "immediately", "urgent", "verify your account", "suspended", "act fast", "limited time", "click here", "expires today", "final notice", "you have won", "congratulations you", "claim your prize"];
const SENSITIVE_ASK_WORDS = ["password", "otp", "one-time code", "pin number", "cvv", "card number", "social security", "id number", "verification code"];
const MONEY_WORDS = ["gift card", "wire transfer", "western union", "bitcoin", "crypto wallet", "send money", "processing fee", "pay a fee", "unlock your account for"];
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"];
const SUSPICIOUS_TLDS = [".tk", ".top", ".xyz", ".click", ".gq", ".ml", ".cf", ".work", ".loan"];
const BRANDS = ["paypal", "google", "apple", "microsoft", "amazon", "netflix", "bank", "revolut", "jcc", "hellenicbank", "bankofcyprus"];

function extractUrls(text) {
  const regex = /((https?:\/\/)?[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(\/[^\s]*)?)/g;
  return text.match(regex) || [];
}

function scoreToVerdict(score) {
  if (score >= 60) return "scam";
  if (score >= 25) return "suspicious";
  return "safe";
}

function isReported(value) {
  const v = value.toLowerCase().trim();
  return reports.some((r) => r.value.toLowerCase().trim() === v || v.includes(r.value.toLowerCase().trim()));
}

// ---------- URL analysis ----------
function analyzeUrl(rawUrl) {
  let reasons = [];
  let score = 0;
  const url = rawUrl.trim();
  const lower = url.toLowerCase();

  if (isReported(url)) {
    score += 60;
    reasons.push("This link has been flagged by other users as a known scam.");
  }
  if (!lower.startsWith("https://")) {
    score += 10;
    reasons.push("No secure (https) connection — legitimate login pages almost always use https.");
  }
  if (/^https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(lower)) {
    score += 30;
    reasons.push("The link uses a raw IP address instead of a real domain name — a common scam tactic.");
  }
  if (SHORTENERS.some((s) => lower.includes(s))) {
    score += 15;
    reasons.push("Uses a link shortener, which hides the real destination.");
  }
  if (SUSPICIOUS_TLDs_check(lower)) {
    score += 20;
    reasons.push("Uses a domain ending often associated with cheap, disposable scam websites.");
  }
  const brandMatch = BRANDS.find((b) => lower.includes(b));
  if (brandMatch) {
    const domainOnly = lower.replace(/^https?:\/\//, "").split("/")[0];
    const looksOfficial = domainOnly === brandMatch + ".com" || domainOnly.endsWith("." + brandMatch + ".com");
    if (!looksOfficial) {
      score += 25;
      reasons.push(`Mentions "${brandMatch}" but the domain doesn't match ${brandMatch}'s real website — a classic lookalike-domain trick.`);
    }
  }
  const hyphenCount = (lower.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    score += 10;
    reasons.push("Unusually many hyphens in the domain, often used to mimic a trusted brand name.");
  }
  const subdomainCount = (lower.replace(/^https?:\/\//, "").split("/")[0].match(/\./g) || []).length;
  if (subdomainCount >= 3) {
    score += 10;
    reasons.push("Long chain of subdomains, sometimes used to disguise the real destination.");
  }

  if (reasons.length === 0) {
    reasons.push("No common scam patterns detected in the link structure.");
  }

  return { score: Math.min(score, 100), reasons };
}
function SUSPICIOUS_TLDs_check(lower) {
  return SUSPICIOUS_TLDS.some((tld) => lower.includes(tld));
}

// ---------- Message analysis ----------
function analyzeMessage(text) {
  let reasons = [];
  let score = 0;
  const lower = text.toLowerCase();

  const urgencyHits = URGENCY_WORDS.filter((w) => lower.includes(w));
  if (urgencyHits.length) {
    score += Math.min(urgencyHits.length * 12, 30);
    reasons.push(`Uses urgency or pressure language ("${urgencyHits[0]}") to rush you into acting.`);
  }

  const sensitiveHits = SENSITIVE_ASK_WORDS.filter((w) => lower.includes(w));
  if (sensitiveHits.length) {
    score += 30;
    reasons.push(`Asks for sensitive information (${sensitiveHits[0]}) — legitimate companies rarely ask for this by message.`);
  }

  const moneyHits = MONEY_WORDS.filter((w) => lower.includes(w));
  if (moneyHits.length) {
    score += 30;
    reasons.push(`Mentions payment methods common in scams ("${moneyHits[0]}"), like gift cards or crypto.`);
  }

  if (/dear (customer|user|valued|member)/i.test(text)) {
    score += 10;
    reasons.push("Generic greeting instead of your actual name — a sign of a mass-sent message.");
  }

  const exclaimCount = (text.match(/!/g) || []).length;
  if (exclaimCount >= 3) {
    score += 8;
    reasons.push("Excessive exclamation marks, often used to create false excitement or urgency.");
  }

  const urls = extractUrls(text);
  let worstLinkScore = 0;
  if (urls.length) {
    urls.forEach((u) => {
      const r = analyzeUrl(u);
      if (r.score > worstLinkScore) worstLinkScore = r.score;
    });
    if (worstLinkScore >= 25) {
      score += Math.round(worstLinkScore * 0.5);
      reasons.push(`Contains a link (${urls[0]}) that itself looks suspicious.`);
    }
  }

  if (reasons.length === 0) {
    reasons.push("No common scam patterns detected in the message text.");
  }

  return { score: Math.min(score, 100), reasons };
}

// ---------- Phone analysis ----------
function analyzePhone(rawPhone) {
  let reasons = [];
  let score = 0;
  const phone = rawPhone.trim();
  const digitsOnly = phone.replace(/[^\d]/g, "");

  if (isReported(phone)) {
    score += 60;
    reasons.push("This number has been flagged by other users as a known scam number.");
  }

  if (/^(\d)\1{4,}$/.test(digitsOnly)) {
    score += 30;
    reasons.push("The number is mostly repeating digits, a pattern common in spoofed caller IDs.");
  }

  const isCyprusMobile = /^(\+?357)?9\d{7}$/.test(digitsOnly.replace(/^357/, "357"));
  const isCyprusLandline = /^(\+?357)?2\d{7}$/.test(digitsOnly);
  if (!isCyprusMobile && !isCyprusLandline && digitsOnly.length <= 12) {
    score += 15;
    reasons.push("Doesn't match a standard Cyprus phone number format — worth double-checking if the caller claimed to be a local company.");
  }

  if (digitsOnly.length > 12) {
    score += 10;
    reasons.push("Unusually long number, sometimes used in international spoofing scams.");
  }

  if (reasons.length === 0) {
    reasons.push("No common scam patterns detected, and this number hasn't been reported yet.");
  }

  return { score: Math.min(score, 100), reasons };
}

// ---------- Render result ----------
function renderResult(containerId, score, reasons, flagValue) {
  const verdict = scoreToVerdict(score);
  const labels = { safe: "Looks safe", suspicious: "Suspicious", scam: "Likely scam" };
  const advice = {
    safe: "No major red flags found. Still, if something feels off, trust that instinct over any score.",
    suspicious: "Proceed with caution. Don't click links, share codes, or send money until you've verified this independently.",
    scam: "Strong scam indicators found. Don't click, reply, call back, or share any information. Consider blocking and reporting it.",
  };

  const container = document.getElementById(containerId);
  container.innerHTML = `
    <div class="score-card ${verdict}">
      <div class="score-top">
        <span class="score-dot ${verdict}"></span>
        <span class="score-label ${verdict}">${labels[verdict]}</span>
        <span class="score-number">${score}/100 risk score</span>
      </div>
      <ul class="reasons">${reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
      <div class="advice">${advice[verdict]}</div>
      ${flagValue ? `<button class="flag-btn" data-flag="${escapeHtml(flagValue)}">Flag this as a scam</button>` : ""}
    </div>
  `;

  const flagBtn = container.querySelector(".flag-btn");
  if (flagBtn) {
    flagBtn.addEventListener("click", () => {
      addReport(flagBtn.dataset.flag, containerId.includes("phone") ? "phone" : "link");
      flagBtn.textContent = "Flagged — thank you";
      flagBtn.disabled = true;
    });
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

// ---------- Wire up buttons ----------
document.getElementById("checkMessage").addEventListener("click", () => {
  const text = document.getElementById("inputMessage").value.trim();
  if (!text) return;
  const { score, reasons } = analyzeMessage(text);
  renderResult("result-message", score, reasons, null);
});

document.getElementById("checkLink").addEventListener("click", () => {
  const url = document.getElementById("inputLink").value.trim();
  if (!url) return;
  const { score, reasons } = analyzeUrl(url);
  renderResult("result-link", score, reasons, url);
});

document.getElementById("checkPhone").addEventListener("click", () => {
  const phone = document.getElementById("inputPhone").value.trim();
  if (!phone) return;
  const { score, reasons } = analyzePhone(phone);
  renderResult("result-phone", score, reasons, phone);
});

document.getElementById("checkQr").addEventListener("click", () => {
  const fileInput = document.getElementById("inputQr");
  const file = fileInput.files[0];
  const resultEl = document.getElementById("result-qr");
  if (!file) {
    resultEl.innerHTML = `<p style="font-size:13px;color:var(--navy-soft);">Upload a QR code image first.</p>`;
    return;
  }
  const img = new Image();
  img.onload = () => {
    const canvas = document.getElementById("qrCanvas");
    canvas.width = img.width;
    canvas.height = img.height;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(img, 0, 0);
    const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const code = jsQR(imageData.data, imageData.width, imageData.height);
    if (!code) {
      resultEl.innerHTML = `<p style="font-size:13px;color:var(--navy-soft);">Couldn't read a QR code in that image. Try a clearer photo.</p>`;
      return;
    }
    const decoded = code.data;
    const isUrl = /^https?:\/\//i.test(decoded) || /\.[a-z]{2,}/i.test(decoded);
    if (isUrl) {
      const { score, reasons } = analyzeUrl(decoded);
      reasons.unshift(`Decoded content: ${decoded}`);
      renderResult("result-qr", score, reasons, decoded);
    } else {
      renderResult("result-qr", 5, [`Decoded content: ${decoded}`, "This doesn't look like a web link — QR scams usually point to a fake website."], null);
    }
  };
  img.src = URL.createObjectURL(file);
});

// ---------- Community reports ----------
function renderReportList() {
  const list = document.getElementById("reportList");
  list.innerHTML = "";
  [...reports].sort((a, b) => b.addedAt - a.addedAt).forEach((r) => {
    const div = document.createElement("div");
    div.className = "report-item";
    div.innerHTML = `<span><strong>${escapeHtml(r.value)}</strong> — ${escapeHtml(r.note || "reported by a user")}</span><span>${r.type}</span>`;
    list.appendChild(div);
  });
}

function addReport(value, type, note) {
  reports.unshift({ value, type, note: note || "reported by a user", addedAt: Date.now() });
  saveReports(reports);
  renderReportList();
}

document.getElementById("submitReport").addEventListener("click", () => {
  const input = document.getElementById("reportInput");
  const value = input.value.trim();
  if (!value) return;
  const type = /^[\d+\s()-]{6,}$/.test(value) ? "phone" : "link";
  addReport(value, type);
  input.value = "";
});

renderReportList();
