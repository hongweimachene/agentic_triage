import ollama

response = ollama.chat(
    model="gemma2:2b",
    messages=[{"role": "user", "content": "Reply with OK."}],
)
print(response.message.content)