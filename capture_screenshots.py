import asyncio
from playwright.async_api import async_playwright
import os

async def capture_dashboard():
    results_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'simulation', 'results', 'screenshots')
    os.makedirs(results_dir, exist_ok=True)
    
    print("Launching Playwright...")
    async with async_playwright() as p:
        # Launch headless browser (Chromium)
        browser = await p.chromium.launch(headless=True)
        # Set a standard desktop viewport for good screenshot layout
        context = await browser.new_context(viewport={'width': 1280, 'height': 800}, device_scale_factor=2)
        page = await context.new_page()
        
        print("Navigating to UI dashboard...")
        await page.goto("http://127.0.0.1:5000")
        
        # --- 1. Baseline Test ---
        print("Running Baseline Test...")
        # Ensure Baseline mode is active
        await page.click("#mode-baseline")
        # Click Run
        await page.click("#runSimBtn")
        
        # Wait for simulation to finish
        # The spinner loses the 'hidden' class while running, and regains it when done.
        # Alternatively, we can wait for the 'sim-running' class to be removed from '.app-container'
        await page.wait_for_selector(".app-container:not(.sim-running)", state="attached", timeout=15000)
        
        # Give charts a moment to fully render/load
        await asyncio.sleep(2)
        
        # Capture Baseline Screenshot
        base_path = os.path.join(results_dir, "ui_baseline_results.png")
        await page.screenshot(path=base_path, full_page=True)
        print(f"Captured: {base_path}")
        
        # --- 2. Secured Test ---
        print("Running Secured Test...")
        # Switch to Secured mode
        await page.click("#mode-secured")
        # Click Run
        await page.click("#runSimBtn")
        
        # Wait for simulation to finish
        await page.wait_for_selector(".app-container:not(.sim-running)", state="attached", timeout=15000)
        
        # Give charts a moment to fully render/load
        await asyncio.sleep(2)
        
        # Capture Secured Screenshot
        sec_path = os.path.join(results_dir, "ui_secured_results.png")
        await page.screenshot(path=sec_path, full_page=True)
        print(f"Captured: {sec_path}")
        
        await browser.close()
        print("Screenshots captured successfully!")

if __name__ == "__main__":
    asyncio.run(capture_dashboard())
