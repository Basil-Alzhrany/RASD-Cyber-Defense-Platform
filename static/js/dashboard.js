const $ = id => document.getElementById(id);

let english = false;
let alerts = [];
let previous = null;
let connected = false;
let updated = null;
let pulseTimer;

const text = (ar, en) => english ? en : ar;

document.querySelectorAll("[data-en]").forEach(el => {
    el.dataset.ar = el.textContent.trim();
});

function updateClock() {
    $("clock").textContent = new Date().toLocaleString(
        english ? "en-GB" : "ar-SA-u-ca-gregory",
        { timeZone: "Asia/Riyadh" }
    );
}

function drawCanvas(id) {
    const canvas = $(id);
    const ratio = window.devicePixelRatio || 1;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;

    canvas.width = w * ratio;
    canvas.height = h * ratio;

    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    ctx.font = "12px Arial";

    return {ctx, w, h};
}

function activityChart() {
    const {ctx, w, h} = drawCanvas("activityChart");

    const times = alerts.map(a => Date.parse(a.time))
        .filter(Number.isFinite);

    if (!times.length) {
        ctx.fillStyle = "#92aaa5";
        ctx.textAlign = "center";
        ctx.fillText(text("لا توجد بيانات", "No data"), w/2, h/2);
        return;
    }

    const end = Math.floor(Math.max(...times) / 60000);
    const values = Array(12).fill(0);

    times.forEach(t => {
        const index = 11 - (end - Math.floor(t / 60000));
        if (index >= 0 && index < 12) values[index]++;
    });

    const maximum = Math.max(1, ...values);
    const step = (w - 45) / 12;

    ctx.textAlign = "center";
    ctx.fillStyle = "#92aaa5";

    ctx.fillText(
        text("آخر 12 دقيقة حتى أحدث تنبيه",
             "12 minutes ending at latest alert"),
        w/2, 15
    );

    for (let i = 0; i <= 4; i++) {
        const y = 35 + i * (h - 75) / 4;
        ctx.strokeStyle = "#21443d";
        ctx.beginPath();
        ctx.moveTo(25, y);
        ctx.lineTo(w - 10, y);
        ctx.stroke();
    }

    values.forEach((v, i) => {
        const x = 30 + i * step;
        const height = v / maximum * (h - 90);
        const y = h - 40 - height;

        const gradient = ctx.createLinearGradient(0, 25, 0, h);
        gradient.addColorStop(0, "#48ffbf");
        gradient.addColorStop(1, "#087452");

        ctx.fillStyle = gradient;
        ctx.fillRect(x, y, step * 0.65, height);

        ctx.fillStyle = "#edf9f5";

        if (v > 0) {
            ctx.fillText(v, x + step * 0.325, y - 7);
        }

        if (i % (w < 400 ? 4 : 2) === 0 || i === 11) {
            const time = new Date((end - 11 + i) * 60000);
            const label = time.toLocaleTimeString("en-GB", {
                hour: "2-digit",
                minute: "2-digit",
                timeZone: "Asia/Riyadh"
            });

            ctx.fillStyle = "#92aaa5";
            ctx.fillText(label, x + step * 0.325, h - 15);
        }
    });
}

function protocolChart() {
    const {ctx, w, h} = drawCanvas("protocolChart");

    const counts = new Map();

    alerts.forEach(a => {
        const p = a.protocol || "Other";
        counts.set(p, (counts.get(p) || 0) + 1);
    });

    const colors = [
        "#32e6a1", "#57b8ff", "#f7bd56",
        "#ff5269", "#ae8bff", "#62e3dc"
    ];

    const cx = w / 2;
    const cy = 98;
    const radius = Math.min(72, w * 0.27);
    let angle = -Math.PI / 2;

    ctx.lineWidth = 19;
    ctx.strokeStyle = "#183b32";

    ctx.beginPath();
    ctx.arc(cx, cy, radius, 0, Math.PI * 2);
    ctx.stroke();

    const entries = [...counts.entries()]
        .sort((a,b) => b[1] - a[1]);

    if (entries.length > 6) {
        const other = entries.splice(5)
            .reduce((sum, item) => sum + item[1], 0);
        entries.push([text("أخرى", "Other"), other]);
    }

    entries.forEach(([name, count], i) => {
        const slice = count / alerts.length * Math.PI * 2;

        ctx.beginPath();
        ctx.arc(cx, cy, radius, angle, angle + slice);
        ctx.strokeStyle = colors[i];
        ctx.stroke();
        angle += slice;

        ctx.fillStyle = colors[i];
        ctx.font = "12px Arial";
        ctx.textAlign = "center";

        const x = (i % 2 === 0) ? w * 0.25 : w * 0.75;
        const y = 208 + Math.floor(i / 2) * 21;

        ctx.fillText(name + " (" + count + ")", x, y);
    });

    ctx.fillStyle = "#edf9f5";
    ctx.font = "bold 30px Arial";
    ctx.textAlign = "center";
    ctx.fillText(alerts.length, cx, cy + 4);

    ctx.font = "12px Arial";
    ctx.fillStyle = "#92aaa5";
    ctx.fillText(text("تنبيه", "Alerts"), cx, cy + 25);
}

function render() {
    $("status").textContent = connected
        ? text("متصل بالسجلات", "Logs connected")
        : text("تعذر الاتصال", "Disconnected");

    $("status").className = connected ? "online" : "offline";

    $("total").textContent = alerts.length;

    $("high").textContent =
        alerts.filter(a => Number(a.severity) === 1).length;

    $("sources").textContent =
        new Set(alerts.map(a => a.source).filter(Boolean)).size;

    $("targets").textContent =
        new Set(alerts.map(a => a.destination).filter(Boolean)).size;

    $("lastUpdate").textContent = updated
        ? text("آخر تحديث ", "Last update ") +
          updated.toLocaleTimeString("en-GB", {
              timeZone: "Asia/Riyadh"
          })
        : "—";

    const table = $("alertTable");
    table.replaceChildren();

    alerts.slice(0, 100).forEach(a => {
        const row = document.createElement("tr");

        const date = new Date(a.time);

        const values = [
            date.toLocaleString("en-GB", {
                timeZone: "Asia/Riyadh"
            }),
            a.source,
            a.destination,
            a.protocol,
            a.signature
        ];

        values.forEach(value => {
            const td = document.createElement("td");
            td.textContent = value || "—";
            td.dir = "auto";
            row.appendChild(td);
        });

        const td = document.createElement("td");
        const badge = document.createElement("span");

        const severity = Number(a.severity);

        if (severity === 1) {
            badge.className = "badge high";
            badge.textContent = text("عالية", "High");
        } else if (severity === 2) {
            badge.className = "badge medium";
            badge.textContent = text("متوسطة", "Medium");
        } else if (severity === 3) {
            badge.className = "badge low";
            badge.textContent = text("منخفضة", "Low");
        } else {
            badge.className = "badge";
            badge.textContent = text("غير محددة", "Unknown");
        }

        td.appendChild(badge);
        row.appendChild(td);
        table.appendChild(row);
    });

    if (!alerts.length) {
        const row = table.insertRow();
        const cell = row.insertCell();
        cell.colSpan = 6;
        cell.textContent = connected
            ? text("لا توجد تنبيهات", "No alerts")
            : text("البيانات غير متاحة", "Data unavailable");
    }

    activityChart();
    protocolChart();
}

function pulseLogo() {
    const logo = $("logo");
    clearTimeout(pulseTimer);
    logo.classList.remove("alert-active");
    void logo.offsetWidth;
    logo.classList.add("alert-active");

    pulseTimer = setTimeout(() => {
        logo.classList.remove("alert-active");
    }, 4100);
}

async function refresh() {
    try {
        const response = await fetch("/api/alerts", {
            cache: "no-store"
        });

        if (!response.ok) throw new Error("API unavailable");

        const data = await response.json();

        if (!Array.isArray(data.alerts)) {
            throw new Error("Invalid data");
        }

        alerts = data.alerts;
        connected = true;
        updated = new Date();

        const newest = alerts.length
            ? JSON.stringify(alerts[0]) : "";

        if (previous !== null && newest && newest !== previous) {
            pulseLogo();
        }

        previous = newest;

    } catch (error) {
        connected = false;
        console.error(error);
    }

    render();
    setTimeout(refresh, 5000);
}

$("language").addEventListener("click", () => {
    english = !english;

    document.documentElement.lang = english ? "en" : "ar";
    document.documentElement.dir = english ? "ltr" : "rtl";

    $("language").textContent = english ? "عربي" : "EN";

    document.querySelectorAll("[data-en]").forEach(el => {
        el.textContent = english ? el.dataset.en : el.dataset.ar;
    });

    updateClock();
    render();
});

window.addEventListener("resize", () => {
    activityChart();
    protocolChart();
});

updateClock();
setInterval(updateClock, 1000);
refresh();
