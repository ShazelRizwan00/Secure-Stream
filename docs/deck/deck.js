/* SecureStream submission deck — navigation only, no framework, no build step.
 *
 * Two blocks at the top are meant to be edited by the group: MEMBERS (title slide) and
 * FACTS (numbers quoted outside the captures). Everything else is derived from the DOM, so
 * adding or reordering a <section class="slide"> automatically updates the dots and counter.
 */

const MEMBERS = [
  { name: "Shazel Rizwan", role: "project lead · cryptographic core" },
  { name: "Hamza Basit Ali", role: "network protocol & transfer" },
  { name: "Hammad Aftab Malik", role: "CLI & terminal interface" },
  { name: "Rao Jawad-ur-Rehman", role: "testing & security validation" },
  { name: "Rao Ahmed Shehryar", role: "benchmarking & documentation" },
];

/* Kept in sync with docs/deck/assets/facts.json and benchmarks/results/results.csv. */
const FACTS = {
  date: "2026",
  version: "v1.0.0",
};

const slides = Array.from(document.querySelectorAll(".slide"));
const dots = document.getElementById("dots");
const counter = document.getElementById("counter");
const stage = document.getElementById("stage");
const drawer = document.getElementById("notes-drawer");
const notesTitle = document.getElementById("notes-title");
const notesBody = document.getElementById("notes-body");

let index = 0;
let notesOpen = false;

function clampIndex(value) {
  if (Number.isNaN(value)) return 0;
  return Math.min(Math.max(value, 0), slides.length - 1);
}

/* ------------------------------------------------------------------ content */

function renderMembers() {
  const list = document.getElementById("members");
  if (!list) return;
  list.innerHTML = MEMBERS.map(
    (member, i) => `
      <li>
        <span class="member-no">${String(i + 1).padStart(2, "0")}</span>
        <span>
          <span class="member-name">${member.name}</span>
          <span class="member-role">${member.role}</span>
        </span>
      </li>`
  ).join("");
}

function renderFooterDate() {
  const target = document.getElementById("deck-date");
  if (target) target.textContent = `${FACTS.version} · ${FACTS.date}`;
}

function renderDots() {
  dots.innerHTML = "";
  slides.forEach((slide, i) => {
    const dot = document.createElement("button");
    dot.type = "button";
    dot.title = slide.dataset.label || `Slide ${i + 1}`;
    dot.setAttribute("aria-label", `Go to slide ${i + 1}: ${dot.title}`);
    dot.addEventListener("click", () => show(i));
    dots.appendChild(dot);
  });
}

/* ------------------------------------------------------------------ navigation */

function readHash() {
  const fromHash = Number.parseInt(window.location.hash.replace("#", ""), 10);
  if (!Number.isNaN(fromHash)) return fromHash - 1;
  const fromQuery = Number.parseInt(new URLSearchParams(window.location.search).get("slide") || "", 10);
  return Number.isNaN(fromQuery) ? 0 : fromQuery - 1;
}

function syncNotes() {
  const source = slides[index].querySelector(".notes");
  notesBody.innerHTML = source ? source.innerHTML : "";
  notesTitle.textContent = `${slides[index].dataset.label || "Slide"} · notes`;
}

function show(next) {
  index = clampIndex(next);
  slides.forEach((slide, i) => slide.classList.toggle("active", i === index));
  Array.from(dots.children).forEach((dot, i) => dot.classList.toggle("active", i === index));
  counter.textContent = `${index + 1} / ${slides.length}`;
  try {
    if (window.location.hash !== `#${index + 1}`) {
      // file:// documents have a null origin and may refuse history writes; the hash is a
      // convenience (deep links), never the source of truth, so a refusal is harmless.
      history.replaceState(null, "", `#${index + 1}`);
    }
  } catch (err) {
    /* ignored: see above */
  }
  syncNotes();
}

function step(delta) {
  show(index + delta);
}

function toggleNotes(force) {
  notesOpen = force === undefined ? !notesOpen : force;
  drawer.classList.toggle("open", notesOpen);
}

/* ------------------------------------------------------------------ scaling */

function fit() {
  const scale = Math.min(window.innerWidth / 1280, window.innerHeight / 720);
  stage.style.setProperty("--scale", String(scale));
}

/* ------------------------------------------------------------------ wiring */

window.addEventListener("keydown", (event) => {
  const key = event.key;
  if (key === "ArrowRight" || key === "PageDown" || key === " " || key === "Enter") {
    event.preventDefault();
    step(1);
  } else if (key === "ArrowLeft" || key === "PageUp" || key === "Backspace") {
    event.preventDefault();
    step(-1);
  } else if (key === "Home") {
    event.preventDefault();
    show(0);
  } else if (key === "End") {
    event.preventDefault();
    show(slides.length - 1);
  } else if (key === "n" || key === "N") {
    event.preventDefault();
    toggleNotes();
  } else if (key === "p" || key === "P") {
    event.preventDefault();
    window.print();
  } else if (key === "Escape") {
    toggleNotes(false);
  }
});

window.addEventListener("hashchange", () => show(readHash()));
window.addEventListener("resize", fit);

document.addEventListener("click", (event) => {
  if (drawer.contains(event.target) || event.target.closest(".hud") || event.target.closest("a")) return;
  const third = window.innerWidth / 3;
  if (event.clientX > third * 2) step(1);
  else if (event.clientX < third) step(-1);
});

window.addEventListener("beforeprint", () => {
  slides.forEach((slide) => slide.classList.add("active"));
});

window.addEventListener("afterprint", () => {
  slides.forEach((slide, i) => slide.classList.toggle("active", i === index));
});

renderMembers();
renderFooterDate();
renderDots();
fit();
show(readHash());

/* A missing capture is a build error, not a mystery blank frame — say so on the slide. */
document.querySelectorAll(".frame img, .plot img").forEach((img) => {
  img.addEventListener("error", () => {
    const broken = document.createElement("div");
    broken.className = "broken";
    broken.textContent = `missing capture: ${img.getAttribute("src")} — run: py tools/capture_cycle.py`;
    img.replaceWith(broken);
  });
});
