from flask import Flask, render_template, request, send_file
import requests
from bs4 import BeautifulSoup
from fpdf import FPDF
from matplotlib import pyplot as plt
import os
from datetime import datetime

def detect_sql_injection(url):
    payloads = ["'", "' OR '1'='1", "'--"]
    for payload in payloads:
        test_url = f"{url}{payload}"
        try:
            response = requests.get(test_url)
            if "sql" in response.text.lower():
                return "Critical"
        except:
            continue
    return "Safe"

def detect_xss(url):
    payload = "<script>alert('XSS')</script>"
    try:
        response = requests.get(url, params={'q': payload})
        if payload in response.text:
            return "High"
    except:
        pass
    return "Safe"

def detect_csrf(url):
    try:
        response = requests.get(url)
        if 'csrf' not in response.text.lower():
            return "Medium"
    except:
        pass
    return "Safe"

def detect_directory_traversal(url):
    payloads = ["../", "..\\"]
    for payload in payloads:
        test_url = f"{url}/{payload}etc/passwd"
        try:
            response = requests.get(test_url)
            if "root:x" in response.text:
                return "High"
        except:
            continue
    return "Safe"

def detect_security_headers(url):
    try:
        response = requests.get(url)
        headers = response.headers
        missing_headers = []
        security_headers = ['X-Frame-Options', 'X-XSS-Protection', 'Strict-Transport-Security']
        for header in security_headers:
            if header not in headers:
                missing_headers.append(header)
        if missing_headers:
            return "Low"
    except:
        return "Low"
    return "Safe"

def generate_chart(results, filename):
    labels = results.keys()
    sizes = [1 if status != "Safe" else 0 for status in results.values()]
    colors = ['red' if status != "Safe" else 'green' for status in results.values()]
    explode = [0.1 if status != "Safe" else 0 for status in results.values()]

    plt.figure(figsize=(8, 8))
    plt.pie(sizes, labels=labels, colors=colors, autopct='%1.1f%%', startangle=140, explode=explode)
    plt.title('Vulnerability Overview')
    plt.legend(labels, loc="best")
    plt.axis('equal')
    plt.tight_layout()
    plt.savefig(filename)
    plt.close()

def generate_pdf_report(results, filename):
    pdf = FPDF()
    pdf.add_page()

    # Cover Page
    pdf.set_font("Arial", 'B', 20)
    pdf.cell(200, 20, txt="Vulnerability Scan Report", ln=True, align='C')
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt=f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align='C')
    pdf.ln(20)

    # Executive Summary
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="Executive Summary", ln=True)
    pdf.set_font("Arial", size=12)
    pdf.multi_cell(0, 10, "This report provides an overview of the security vulnerabilities detected in the scanned URL. "
                          "The findings are categorized by severity and include recommendations for remediation.")
    pdf.ln(10)

    # Table Header
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(50, 10, "Vulnerability", 1, 0, 'C')
    pdf.cell(30, 10, "Severity", 1, 0, 'C')
    pdf.cell(60, 10, "Description", 1, 0, 'C')
    pdf.cell(50, 10, "Remedy", 1, 1, 'C')

    # Table Content
    pdf.set_font("Arial", size=12)
    for vuln, severity in results.items():
        description = "Description of the vulnerability."
        remedy = "No action required, link is secure."
        
        # Set background color based on severity
        if severity == "Critical":
            pdf.set_fill_color(183, 28, 28)  # Dark Red (#B71C1C)
            remedy = "Immediate action required. Implement parameterized queries and input validation."
        elif severity == "High":
            pdf.set_fill_color(245, 18, 18)  # Red (#E53935)
            remedy = "Implement input sanitization and use Content Security Policy."
        elif severity == "Medium":
            pdf.set_fill_color(251, 140, 0)  # Orange (#FB8C00)
            remedy = "Use anti-CSRF tokens and ensure proper session management."
        elif severity == "Low":
            pdf.set_fill_color(253, 216, 53)  # Yellow (#FDD835)
            remedy = "Review and fix if necessary. Regular monitoring is advised."
        else:  # Info or Safe
            pdf.set_fill_color(144, 164, 174)  # Blue-Grey (#90A4AE)
            remedy = "No immediate action required. Continue monitoring."


        if vuln == "SQL Injection":
            description = "Allows attackers to execute arbitrary SQL code."
        elif vuln == "XSS":
            description = "Enables attackers to inject malicious scripts."
        elif vuln == "CSRF":
            description = "Forces a user to execute unwanted actions."
        elif vuln == "Directory Traversal":
            description = "Allows attackers to access restricted directories."
        elif vuln == "Missing Security Headers":
            description = "Important security headers are missing."

        # Calculate the height of the row
        row_height = max(pdf.get_string_width(description), pdf.get_string_width(remedy)) / 60 * 10

        # Draw cells
        pdf.cell(50, row_height, vuln, 1)
        pdf.cell(30, row_height, severity, 1, 0, 'C', fill=True) 
        pdf.multi_cell(60, row_height / 2, description, 1)
        x, y = pdf.get_x(), pdf.get_y()
        pdf.set_xy(x + 140, y - row_height) 
        pdf.multi_cell(50, row_height / 2, remedy, 1)
        pdf.set_xy(x, y + row_height)  

    # Reset fill color to default
    pdf.set_fill_color(255, 255, 255)

    # Save the PDF
    pdf.output(filename)

def is_valid_url(url):
    try:
        # Check if URL starts with http:// or https://
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            
        # Try to make a HEAD request to validate URL
        response = requests.head(url, timeout=5)
        return True, url
    except requests.RequestException:
        return False, None

def scan_url(url):
    # First validate the URL
    is_valid, formatted_url = is_valid_url(url)
    if not is_valid:
        return {
            "error": "Invalid URL. Please check the URL and try again.",
            "results": None
        }
    
    # Continue with scanning if URL is valid
    results = {
        "SQL Injection": detect_sql_injection(formatted_url),
        "XSS": detect_xss(formatted_url),
        "CSRF": detect_csrf(formatted_url),
        "Directory Traversal": detect_directory_traversal(formatted_url),
        "Missing Security Headers": detect_security_headers(formatted_url)
    }
    return {"error": None, "results": results}

app = Flask(__name__)

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        url = request.form['url']
        scan_results = scan_url(url)
        
        if scan_results["error"]:
            return render_template('index.html', error=scan_results["error"])
            
        results = scan_results["results"]
        report_file = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        generate_pdf_report(results, report_file)
        return render_template('results.html', results=results, report_file=report_file)
    return render_template('index.html')

@app.route('/download/<filename>')
def download_file(filename):
    return send_file(filename, as_attachment=True)

if __name__ == '__main__':
    app.run(debug=True)
