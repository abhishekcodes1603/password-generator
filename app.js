/**
 * Cryptographically secure password generator and UI controller.
 * Works in browser environments and exports core helpers for Node testing.
 */

const CHAR_SETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  numbers: "0123456789",
  symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?",
};

const AMBIGUOUS_CHARS = new Set(["0", "O", "o", "1", "l", "I"]);

const MIN_LENGTH = 6;
const MAX_LENGTH = 64;
const MAX_HISTORY = 5;

/**
 * Returns a uniformly distributed random integer in [0, max) using Web Crypto.
 * Uses rejection sampling to prevent modulo bias.
 * @param {number} max - Exclusive upper bound (must be > 0).
 * @param {Crypto} [cryptoImpl] - Optional crypto implementation.
 * @returns {number}
 */
function getSecureRandomInt(max, cryptoImpl = globalThis.crypto) {
  if (!cryptoImpl || typeof cryptoImpl.getRandomValues !== "function") {
    throw new Error("Secure crypto.getRandomValues is unavailable.");
  }
  if (!Number.isInteger(max) || max <= 0) {
    throw new RangeError("max must be a positive integer.");
  }

  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % max);
  const buffer = new Uint32Array(1);

  while (true) {
    cryptoImpl.getRandomValues(buffer);
    if (buffer[0] <= limit) {
      return buffer[0] % max;
    }
  }
}

/**
 * Shuffles an array in place using Fisher-Yates with a CSPRNG.
 * @template T
 * @param {T[]} items
 * @param {Crypto} [cryptoImpl]
 * @returns {T[]}
 */
function shuffleSecure(items, cryptoImpl = globalThis.crypto) {
  for (let i = items.length - 1; i > 0; i--) {
    const j = getSecureRandomInt(i + 1, cryptoImpl);
    const tmp = items[i];
    items[i] = items[j];
    items[j] = tmp;
  }
  return items;
}

/**
 * Filters ambiguous characters out of a character set when requested.
 * @param {string} charset
 * @param {boolean} excludeAmbiguous
 * @returns {string}
 */
function filterAmbiguous(charset, excludeAmbiguous) {
  if (!excludeAmbiguous) return charset;
  return Array.from(charset)
    .filter((ch) => !AMBIGUOUS_CHARS.has(ch))
    .join("");
}

/**
 * Builds active character pools from user options.
 * @param {{ uppercase: boolean, lowercase: boolean, numbers: boolean, symbols: boolean, excludeAmbiguous?: boolean }} options
 * @returns {{ pools: string[], combinedPool: string }}
 */
function buildCharacterPools(options) {
  const keys = ["uppercase", "lowercase", "numbers", "symbols"];
  const pools = keys
    .filter((key) => Boolean(options[key]))
    .map((key) => filterAmbiguous(CHAR_SETS[key], Boolean(options.excludeAmbiguous)))
    .filter((pool) => pool.length > 0);

  return {
    pools,
    combinedPool: pools.join(""),
  };
}

/**
 * Generates a password meeting the provided constraints.
 * Guarantees at least one character from each selected pool when length allows.
 * @param {{
 *   length: number,
 *   uppercase: boolean,
 *   lowercase: boolean,
 *   numbers: boolean,
 *   symbols: boolean,
 *   excludeAmbiguous?: boolean
 * }} options
 * @param {Crypto} [cryptoImpl]
 * @returns {{ password: string, poolSize: number, entropyBits: number }}
 */
function generatePassword(options, cryptoImpl = globalThis.crypto) {
  const length = Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.floor(Number(options.length) || 16)));
  const { pools, combinedPool } = buildCharacterPools(options);

  if (pools.length === 0 || combinedPool.length === 0) {
    return { password: "", poolSize: 0, entropyBits: 0 };
  }

  const chars = [];

  // Guarantee coverage of each enabled character set.
  const guaranteedPools = pools.slice(0, length);
  for (const pool of guaranteedPools) {
    chars.push(pool[getSecureRandomInt(pool.length, cryptoImpl)]);
  }

  // Fill remaining positions from the combined character pool.
  while (chars.length < length) {
    chars.push(combinedPool[getSecureRandomInt(combinedPool.length, cryptoImpl)]);
  }

  shuffleSecure(chars, cryptoImpl);

  const entropyBits = Math.round(length * Math.log2(combinedPool.length));
  return {
    password: chars.join(""),
    poolSize: combinedPool.length,
    entropyBits,
  };
}

/**
 * Maps entropy bits to a human-readable strength tier.
 * @param {number} entropyBits
 * @returns {{ level: number, label: string, colorClass: string, barClass: string }}
 */
function evaluateStrength(entropyBits) {
  if (entropyBits <= 0) {
    return { level: 0, label: "None", colorClass: "text-slate-500", barClass: "bg-slate-800" };
  }
  if (entropyBits < 45) {
    return { level: 1, label: "Weak", colorClass: "text-rose-400", barClass: "bg-rose-500" };
  }
  if (entropyBits < 65) {
    return { level: 2, label: "Fair", colorClass: "text-amber-400", barClass: "bg-amber-400" };
  }
  if (entropyBits < 90) {
    return { level: 3, label: "Good", colorClass: "text-cyan-400", barClass: "bg-cyan-400" };
  }
  return { level: 4, label: "Very Strong", colorClass: "text-emerald-400", barClass: "bg-emerald-500" };
}

/**
 * Initializes DOM event listeners in browser contexts.
 */
function initApp() {
  const passwordOutput = document.getElementById("password-output");
  const lengthSlider = document.getElementById("length-slider");
  const lengthNumber = document.getElementById("length-number");
  const optUppercase = document.getElementById("opt-uppercase");
  const optLowercase = document.getElementById("opt-lowercase");
  const optNumbers = document.getElementById("opt-numbers");
  const optSymbols = document.getElementById("opt-symbols");
  const optExcludeAmbiguous = document.getElementById("opt-exclude-ambiguous");
  const regenerateBtn = document.getElementById("regenerate-btn");
  const generatePrimaryBtn = document.getElementById("generate-primary-btn");
  const copyBtn = document.getElementById("copy-btn");
  const copyIcon = document.getElementById("copy-icon");
  const checkIcon = document.getElementById("check-icon");
  const copyLabel = document.getElementById("copy-label");
  const toggleVisibilityBtn = document.getElementById("toggle-visibility-btn");
  const eyeOpenIcon = document.getElementById("eye-open-icon");
  const eyeClosedIcon = document.getElementById("eye-closed-icon");
  const strengthLabel = document.getElementById("strength-label");
  const entropyLabel = document.getElementById("entropy-label");
  const strengthBars = Array.from(document.querySelectorAll("[data-strength-bar]"));
  const validationError = document.getElementById("validation-error");
  const historyList = document.getElementById("history-list");
  const clearHistoryBtn = document.getElementById("clear-history-btn");

  const sessionHistory = [];
  let copyTimer = null;
  let isMasked = false;

  function readOptions() {
    return {
      length: Number(lengthSlider.value),
      uppercase: optUppercase.checked,
      lowercase: optLowercase.checked,
      numbers: optNumbers.checked,
      symbols: optSymbols.checked,
      excludeAmbiguous: optExcludeAmbiguous.checked,
    };
  }

  function updateStrengthUI(entropyBits) {
    const strength = evaluateStrength(entropyBits);
    strengthLabel.textContent = strength.label;
    strengthLabel.className = `font-semibold ${strength.colorClass}`;
    entropyLabel.textContent = entropyBits > 0 ? `~${entropyBits} bits` : "0 bits";

    strengthBars.forEach((bar, index) => {
      const active = index < strength.level;
      bar.className = `rounded-full transition-colors duration-300 ${
        active ? strength.barClass : "bg-slate-800"
      }`;
    });
  }

  function renderHistory() {
    historyList.innerHTML = "";
    if (sessionHistory.length === 0) {
      const empty = document.createElement("li");
      empty.className = "text-slate-500 italic";
      empty.textContent = "No recent passwords yet.";
      historyList.appendChild(empty);
      clearHistoryBtn.disabled = true;
      return;
    }

    clearHistoryBtn.disabled = false;
    for (const item of sessionHistory) {
      const li = document.createElement("li");
      li.className =
        "flex items-center justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-2";

      const code = document.createElement("code");
      code.className = "font-mono text-slate-200 truncate";
      code.textContent = item;

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className =
        "shrink-0 rounded-md border border-slate-700 px-2 py-1 text-[11px] font-medium text-slate-300 hover:bg-slate-800 hover:text-white transition";
      btn.textContent = "Copy";
      btn.addEventListener("click", () => {
        copyText(item, () => {
          btn.textContent = "Copied";
          setTimeout(() => {
            btn.textContent = "Copy";
          }, 1200);
        });
      });

      li.append(code, btn);
      historyList.appendChild(li);
    }
  }

  function recordHistory(password) {
    if (!password) return;
    if (sessionHistory[0] === password) return;
    sessionHistory.unshift(password);
    if (sessionHistory.length > MAX_HISTORY) {
      sessionHistory.pop();
    }
    renderHistory();
  }

  function updatePassword(addToHistory = true) {
    const options = readOptions();
    const { password, entropyBits } = generatePassword(options);

    if (!password) {
      passwordOutput.value = "";
      validationError.classList.remove("hidden");
      updateStrengthUI(0);
      return;
    }

    validationError.classList.add("hidden");
    passwordOutput.value = password;
    updateStrengthUI(entropyBits);
    if (addToHistory) {
      recordHistory(password);
    }
  }

  async function copyText(text, onSuccess) {
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const temp = document.createElement("textarea");
        temp.value = text;
        temp.setAttribute("readonly", "");
        temp.style.position = "absolute";
        temp.style.left = "-9999px";
        document.body.appendChild(temp);
        temp.select();
        document.execCommand("copy");
        document.body.removeChild(temp);
      }
      onSuccess();
    } catch {
      // Clipboard access denied; fallback leaves text selectable.
    }
  }

  function handleCopyMain() {
    copyText(passwordOutput.value, () => {
      copyIcon.classList.add("hidden");
      checkIcon.classList.remove("hidden");
      copyLabel.textContent = "Copied!";
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => {
        copyIcon.classList.remove("hidden");
        checkIcon.classList.add("hidden");
        copyLabel.textContent = "Copy";
      }, 1500);
    });
  }

  function syncLength(rawValue) {
    const clamped = Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.floor(Number(rawValue) || MIN_LENGTH)));
    lengthSlider.value = String(clamped);
    lengthNumber.value = String(clamped);
    updatePassword(false);
  }

  lengthSlider.addEventListener("input", (e) => syncLength(e.target.value));
  lengthNumber.addEventListener("change", (e) => syncLength(e.target.value));

  [optUppercase, optLowercase, optNumbers, optSymbols, optExcludeAmbiguous].forEach((el) => {
    el.addEventListener("change", () => updatePassword(true));
  });

  regenerateBtn.addEventListener("click", () => updatePassword(true));
  generatePrimaryBtn.addEventListener("click", () => updatePassword(true));
  copyBtn.addEventListener("click", handleCopyMain);

  toggleVisibilityBtn.addEventListener("click", () => {
    isMasked = !isMasked;
    passwordOutput.type = isMasked ? "password" : "text";
    eyeOpenIcon.classList.toggle("hidden", isMasked);
    eyeClosedIcon.classList.toggle("hidden", !isMasked);
  });

  clearHistoryBtn.addEventListener("click", () => {
    sessionHistory.length = 0;
    renderHistory();
  });

  // Initial generation
  updatePassword(true);
}

if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", initApp);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    CHAR_SETS,
    AMBIGUOUS_CHARS,
    getSecureRandomInt,
    generatePassword,
    evaluateStrength,
    buildCharacterPools,
  };
}
