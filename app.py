from flask import Flask, render_template, jsonify, send_from_directory
import subprocess
import os
import json

app = Flask(__name__)
RESULTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'simulation', 'results')
RESULTS_FILE = os.path.join(RESULTS_DIR, 'results.json')

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/run', methods=['POST'])
def run_simulation():
    try:
        # Run the test suite script in a subprocess
        # Using sys.executable to ensure it uses the venv Python
        import sys
        result = subprocess.run([sys.executable, 'run_all_tests.py'], 
                                capture_output=True, text=True)
                                
        if result.returncode != 0:
            return jsonify({"status": "error", "message": result.stderr}), 500
            
        # Read the newly generated results.json
        if os.path.exists(RESULTS_FILE):
            with open(RESULTS_FILE, 'r') as f:
                data = json.load(f)
            return jsonify({"status": "success", "logs": result.stdout, "data": data})
        else:
            return jsonify({"status": "error", "message": "Simulation ran but results.json not found."}), 500
            
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route('/api/results')
def get_results():
    if os.path.exists(RESULTS_FILE):
        with open(RESULTS_FILE, 'r') as f:
            data = json.load(f)
        return jsonify(data)
    return jsonify({"error": "No results available"}), 404

@app.route('/charts/<path:filename>')
def serve_charts(filename):
    charts_dir = os.path.join(RESULTS_DIR, 'charts')
    return send_from_directory(charts_dir, filename)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
