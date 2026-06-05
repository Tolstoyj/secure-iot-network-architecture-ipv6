document.addEventListener('DOMContentLoaded', () => {
    // Mode toggles
    const modeBaselineBtn = document.getElementById('mode-baseline');
    const modeSecuredBtn = document.getElementById('mode-secured');
    
    // Canvas UI
    const container = document.querySelector('.app-container');
    const svgCanvas = document.getElementById('svg-canvas');
    const canvasContainer = document.getElementById('canvas');
    const canvasTitle = document.getElementById('canvas-title');
    
    // Nodes
    const nodeA = document.getElementById('node-a');
    const nodeB = document.getElementById('node-b');
    const nodeC = document.getElementById('node-c');
    const secBox = document.getElementById('security-box');
    const router = document.getElementById('router');
    const attacker = document.getElementById('attacker');
    
    // Controls
    const runSimBtn = document.getElementById('runSimBtn');
    const btnText = runSimBtn.querySelector('.btn-text');
    const spinner = runSimBtn.querySelector('.spinner');
    
    // Results & Logs
    const terminalOutput = document.getElementById('terminal-output');
    const resLatency = document.getElementById('res-latency');
    const resThroughput = document.getElementById('res-throughput');
    const resStolen = document.getElementById('res-stolen');
    const chartContainer = document.getElementById('chart-container');
    const latencyChart = document.getElementById('latency-chart');
    
    let isSecuredMode = false;
    let currentPaths = [];

    // --- Dynamic SVG Line Drawing ---
    function getCenterCoords(element, targetSvg) {
        const elRect = element.getBoundingClientRect();
        const svgRect = targetSvg.getBoundingClientRect();
        
        // Calculate center relative to the SVG container
        return {
            x: (elRect.left - svgRect.left) + (elRect.width / 2),
            y: (elRect.top - svgRect.top) + (elRect.height / 2)
        };
    }

    function createPath(id, x1, y1, x2, y2, classes, markerEnd) {
        const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
        path.setAttribute("id", id);
        path.setAttribute("class", classes);
        path.setAttribute("d", `M ${x1},${y1} L ${x2},${y2}`);
        if (markerEnd) {
            path.setAttribute("marker-end", `url(#${markerEnd})`);
        }
        return path;
    }

    function drawLines() {
        // Clear existing drawn paths (excluding defs)
        const defs = svgCanvas.querySelector('defs');
        svgCanvas.innerHTML = '';
        svgCanvas.appendChild(defs);
        currentPaths = [];

        // Get coordinates
        const ptA = getCenterCoords(nodeA, svgCanvas);
        const ptB = getCenterCoords(nodeB, svgCanvas);
        const ptC = getCenterCoords(nodeC, svgCanvas);
        
        // Target left middle of Security Box
        const secRect = secBox.getBoundingClientRect();
        const svgRect = svgCanvas.getBoundingClientRect();
        const ptSecIn = {
            x: secRect.left - svgRect.left,
            y: (secRect.top - svgRect.top) + (secRect.height / 2)
        };
        
        // Source right middle of Security Box
        const ptSecOut = {
            x: secRect.right - svgRect.left,
            y: (secRect.top - svgRect.top) + (secRect.height / 2)
        };

        const ptRouter = getCenterCoords(router, svgCanvas);
        const ptAttacker = getCenterCoords(attacker, svgCanvas);

        // Define Connections
        const connections = [
            { id: 'link-a', src: ptA, dst: ptSecIn, cls: 'dynamic-line line-normal', mkr: 'arrow-normal', animCls: 'anim-overlay anim-normal' },
            { id: 'link-b', src: ptB, dst: ptSecIn, cls: 'dynamic-line line-normal', mkr: 'arrow-normal', animCls: 'anim-overlay anim-normal' },
            { id: 'link-c', src: ptC, dst: ptSecIn, cls: 'dynamic-line line-normal', mkr: 'arrow-normal', animCls: 'anim-overlay anim-normal' },
            { id: 'link-sec', src: ptSecOut, dst: ptRouter, cls: 'dynamic-line line-normal', mkr: 'arrow-normal', animCls: 'anim-overlay anim-normal' },
            { id: 'link-attacker', src: ptAttacker, dst: ptRouter, cls: 'dynamic-line line-attack', mkr: 'arrow-attack', animCls: 'anim-overlay anim-attack' },
        ];

        // Draw static lines and their animation overlays
        connections.forEach(conn => {
            const staticPath = createPath(conn.id, conn.src.x, conn.src.y, conn.dst.x, conn.dst.y, conn.cls, conn.mkr);
            const animPath = createPath(`anim-${conn.id}`, conn.src.x, conn.src.y, conn.dst.x, conn.dst.y, conn.animCls, null);
            
            svgCanvas.appendChild(staticPath);
            svgCanvas.appendChild(animPath);
            currentPaths.push(staticPath);
        });
        
        updateLineColors();
    }

    function updateLineColors() {
        const markerMode = isSecuredMode ? 'arrow-secure' : 'arrow-normal';
        currentPaths.forEach(path => {
            if (path.classList.contains('line-normal')) {
                path.style.stroke = isSecuredMode ? 'var(--accent-green)' : 'var(--accent-blue)';
                path.setAttribute('marker-end', `url(#${markerMode})`);
            }
        });
    }

    // Draw on load and window resize
    window.addEventListener('resize', drawLines);
    // Initial draw (slight timeout to let CSS layout settle)
    setTimeout(drawLines, 50);

    // --- Interaction Logic ---
    function setMode(secured) {
        isSecuredMode = secured;
        if (secured) {
            modeSecuredBtn.classList.add('active');
            modeBaselineBtn.classList.remove('active');
            container.classList.add('mode-secured'); // Sets context for CSS
            canvasTitle.textContent = "Simulated IPv6 IoT Environment (Secured: IPsec+SEND)";
            terminalOutput.textContent = "Switched to Secured Mode. Ready to run simulation.";
        } else {
            modeBaselineBtn.classList.add('active');
            modeSecuredBtn.classList.remove('active');
            container.classList.remove('mode-secured');
            canvasTitle.textContent = "Simulated IPv6 IoT Environment (Baseline Unsecured)";
            terminalOutput.textContent = "Switched to Baseline Mode. Ready to run simulation.";
        }
        
        updateLineColors();
        
        // Reset metrics
        resLatency.textContent = "-- ms";
        resThroughput.textContent = "-- kbps";
        resStolen.textContent = "--";
        chartContainer.classList.add('hidden');
    }

    modeBaselineBtn.addEventListener('click', () => setMode(false));
    modeSecuredBtn.addEventListener('click', () => setMode(true));

    // Run Simulation
    runSimBtn.addEventListener('click', async () => {
        // Lock UI
        runSimBtn.disabled = true;
        btnText.textContent = isSecuredMode ? 'Running Secured Test...' : 'Running Baseline Test...';
        spinner.classList.remove('hidden');
        
        // Start Animations
        container.classList.add('sim-running');
        
        terminalOutput.textContent = "Initializing nodes...\nGenerating traffic...\nAttacker attempting ND Spoofing / MITM interception...\n";

        try {
            let dots = 0;
            const logInterval = setInterval(() => {
                terminalOutput.textContent += '... ';
                dots++;
                if (dots > 15) dots = 0;
            }, 400);

            // Fetch from backend
            const response = await fetch('/api/run', { method: 'POST' });
            clearInterval(logInterval);
            const result = await response.json();

            // Stop animations
            container.classList.remove('sim-running');

            if (result.status === 'success') {
                const data = result.data;
                const metrics = isSecuredMode ? data.secured : data.baseline;
                
                const rawLogs = result.logs;
                const marker = isSecuredMode ? "Running SECURED (IPsec+SEND) Simulation" : "Running BASELINE (Unsecured) Simulation";
                const logSlice = rawLogs.substring(rawLogs.indexOf(marker));
                terminalOutput.textContent = logSlice || rawLogs;

                // Update UI Metrics
                resLatency.textContent = `${metrics.latency.toFixed(2)} ms`;
                resThroughput.textContent = `${metrics.throughput.toFixed(2)} kbps`;
                resStolen.textContent = metrics.packets_stolen;

                // Display chart
                const ts = new Date().getTime(); 
                latencyChart.src = `/charts/${data.charts.latency}?t=${ts}`;
                chartContainer.classList.remove('hidden');

            } else {
                terminalOutput.textContent = `Error: ${result.message}`;
            }

        } catch (error) {
            container.classList.remove('sim-running');
            terminalOutput.textContent = `Network Error: ${error.message}`;
        } finally {
            runSimBtn.disabled = false;
            btnText.textContent = 'Run Simulation';
            spinner.classList.add('hidden');
            terminalOutput.scrollTop = terminalOutput.scrollHeight;
        }
    });
});
