async function loadAlerts() {
    const response = await fetch("/alerts");
    const alerts = await response.json();

    const tbody = document.getElementById("alertsTable");
    const totalAlerts = document.getElementById("totalAlerts");
    const maliciousCount = document.getElementById("maliciousCount");
    const suspiciousCount = document.getElementById("suspiciousCount");

    tbody.innerHTML = "";

    let totalMalicious = 0;
    let totalSuspicious = 0;

    alerts.forEach(alert => {
        const vt = alert.intel?.virustotal || {};
        const shodan = alert.intel?.shodan || {};

        const malicious = Number(vt.malicious || 0);
        const suspicious = Number(vt.suspicious || 0);

        totalMalicious += malicious;
        totalSuspicious += suspicious;

        tbody.innerHTML += `
            <tr>
                <td>${alert.time}</td>
                <td>${alert.source || "N/A"}</td>
                <td>${alert.type}</td>
                <td>${alert.value}</td>
                <td>${malicious}</td>
                <td>${suspicious}</td>
                <td>${shodan.country || vt.country || "N/A"}</td>
                <td>${shodan.org || "N/A"}</td>
                <td>${Array.isArray(shodan.ports) ? shodan.ports.join(", ") : "N/A"}</td>
            </tr>
        `;
    });

    totalAlerts.innerText = alerts.length;
    maliciousCount.innerText = totalMalicious;
    suspiciousCount.innerText = totalSuspicious;

}

const analyzeLogsBtn = document.getElementById("analyzeLogsBtn");

if (analyzeLogsBtn) {
    analyzeLogsBtn.addEventListener("click", async () => {
        const response = await fetch("/analyze-logs", {
            method: "POST"
        });

        const result = await response.json();
        console.log(result);

        loadAlerts();
    });
}

const clearBtn = document.getElementById("clearBtn");

if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
        const confirmacion = confirm("¿Deseas limpiar todo el dashboard?");

        if (!confirmacion) return;

        await fetch("/clear", {
            method: "POST"
        });

        loadAlerts();
    });
}

setInterval(loadAlerts, 3000);
loadAlerts();