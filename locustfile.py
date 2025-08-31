from locust import HttpUser, task, between

class ScannerUser(HttpUser):
    wait_time = between(1, 3)  # Simulates user waiting time between requests

    @task(1)
    def load_index_page(self):
        # Load the home page
        self.client.get("/")

    @task(3)
    def perform_url_scan(self):
        # Simulate URL submission for scanning
        self.client.post("/", data={"url": "http://example.com"})
