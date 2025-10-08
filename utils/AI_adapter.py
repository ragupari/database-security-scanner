from services.GeminiApiService import getGeminiResponse


async def get_ai_response(provider: str, prompt: str) -> str:
    """
    Generic AI router. provider: "gemini" | "openai" | ...
    Returns raw text response from the chosen provider.
    """
    provider = provider.lower()
    if provider == "gemini":
        return await getGeminiResponse(prompt)
    
    elif provider == "openai":
        raise NotImplementedError("OpenAI provider not implemented in this router yet.")

    else:
        raise ValueError(f"Unsupported AI provider: {provider}")
