from google import genai
from google.genai import errors

from typing import Final

import config

client = genai.Client(api_key=config.GEMINI_API_KEY)

async def getGeminiResponse(prompt):
    try:
        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
        )
        return response.text
    
    except errors.ClientError as e:
        print(e)
    except errors.ServerError as e:
        print(e)