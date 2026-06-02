let modoArchivo = false;

async function loadTraffic() {
    if (modoArchivo) return;

    const response = await fetch("/traffic");
    const data = await response.json();

    const tbody = document.querySelector("#trafficTable tbody");
    tbody.innerHTML = "";

    data.data.forEach(pkt => {
        let tipo = "";

        if (pkt.type === 8) {
            tipo = "Echo Request";
        } else if (pkt.type === 0) {
            tipo = "Echo Reply";
        } else {
            tipo = pkt.type;
        }

        tbody.innerHTML += `
            <tr>
                <td>${pkt.src}</td>
                <td>${pkt.dst}</td>
                <td>${tipo}</td>
            </tr>
        `;
    });
}

function loadFile() {
    modoArchivo = true;

    const input = document.getElementById("fileInput");
    const file = input.files[0];

    if (!file) {
        alert("Seleccione un archivo");
        return;
    }

    const reader = new FileReader();

    reader.onload = function(event) {
        const content = event.target.result.trim();
        let data = [];

        try {
            data = JSON.parse(content);
        } catch (error) {
            data = content
                .split("\n")
                .map(ip => ip.trim())
                .filter(ip => ip !== "")
                .map(ip => ({
                    src: ip,
                    dst: "Archivo TXT",
                    type: "Manual"
                }));
        }

        const tbody = document.querySelector("#trafficTable tbody");
        tbody.innerHTML = "";

        data.forEach(pkt => {
            tbody.innerHTML += `
                <tr>
                    <td>${pkt.src}</td>
                    <td>${pkt.dst}</td>
                    <td>${pkt.type}</td>
                </tr>
            `;
        });
    };

    reader.readAsText(file);
}

function volverATrafico() {
    modoArchivo = false;
    loadTraffic();
}

setInterval(loadTraffic, 2000);
loadTraffic();