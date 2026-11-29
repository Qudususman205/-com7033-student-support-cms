from app import create_app

app = create_app()

if __name__ == "__main__":
    # Debug mode disabled by default to prevent Werkzeug debugger RCE (STRIDE T-06)
    app.run(host="127.0.0.1", port=5000, debug=False)
