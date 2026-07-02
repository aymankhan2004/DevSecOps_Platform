# Import the FastAPI class, which provides the tools to build our web API
from fastapi import FastAPI 
# Import Uvicorn, which is a lightning-fast web server that will run our FastAPI code
import uvicorn 
# Create an instance of the FastAPI application and assign it to the variable 'app'
app = FastAPI(title="DevSecOps Platform API")
'''@ (Decorator): This symbol connects the web framework (FastAPI) to the Python function immediately below it.
app: This refers to the FastAPI application you created in the previous step.
.get: This specifies the HTTP method. A GET request is the standard way a web browser asks a server to send data.
("/"): This is the URL path. A single slash represents the "root" or default homepage of your application (for ex, http://localhost:8000/).'''
@app.get("/")
def health_check():
    # When a user or frontend hits this URL, return this JSON dictionary
    #{ ... }: The curly braces create a dictionary in Python, which is automatically converted into JSON by FastAPI.
    return {"status": "Secure", "message": "DevSecOps API is running."}
'''It tells the computer to only run the code below it if you execute this exact file directly. If another file imports this code, the server won't accidentally start twice.'''
if __name__ == "__main__":
    # Start the server, attach it to our 'app', run it on your local machine (127.0.0.1) on port 8000
    # reload=True means the server will automatically restart whenever we save changes to this file
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)