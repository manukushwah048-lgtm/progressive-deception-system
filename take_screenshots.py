import asyncio
from playwright.async_api import async_playwright
import subprocess
import time
import os

async def main():
    # Start the server
    print("Starting server...")
    proc = subprocess.Popen(["./run.sh", "--no-browser"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5) # Wait for anvil and server to start
    
    print("Taking screenshots...")
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()
        
        # Dashboard
        await page.goto("http://127.0.0.1:8080/ops")
        await page.wait_for_timeout(2000) # wait for data to load
        await page.screenshot(path="dashboard_screenshot.png", full_page=True)
        
        # Attacker Console
        await page.goto("http://127.0.0.1:8080/")
        await page.wait_for_timeout(1000)
        await page.screenshot(path="attacker_screenshot.png", full_page=True)

        # Portal
        await page.goto("http://127.0.0.1:8080/portal")
        await page.wait_for_timeout(1000)
        await page.screenshot(path="portal_screenshot.png", full_page=True)

        await browser.close()
        
    print("Stopping server...")
    proc.terminate()
    proc.wait()
    print("Done")

asyncio.run(main())
