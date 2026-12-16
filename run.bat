@echo off
REM ScamHelp prototype - start the server on Windows.
REM Optional settings (remove REM to use):
REM set LLM_ENABLED=0           (turn off the language model)
REM set LLM_TIMEOUT=60          (seconds to wait for Ollama; a laptop without a GPU needs about 30-60)
REM set OLLAMA_MODEL=gemma3:4b
cd /d %~dp0
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
pause
