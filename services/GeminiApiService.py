from google import genai
from google.genai import errors
from google.genai import types # Importing the types module to access GenerateContentConfig


from typing import Final

import config

client = genai.Client(api_key=config.GEMINI_API_KEY)

async def getGeminiResponse(prompt):
    try:
        # --- Configuration Tweaks Here ---
        
        # 1. Define the generation configuration
        my_config = types.GenerateContentConfig(
            # Set a low temperature for a more predictable, factual response
            temperature=0.2,
            
            # Limit the response to a maximum of 512 tokens
            max_output_tokens=512,
            
            # Stop generating if the model writes 'STOP' or '---'
            stop_sequences=['STOP', '---'], 
            
            # Adjust Top-P for slightly more diversity within the lower temperature
            top_p=0.8,
            
            # Limit token selection to the top 40 most probable tokens
            top_k=40 
        )

        response = client.models.generate_content(
            model="gemini-2.0-flash",
            contents=prompt,
            config=my_config
        )
        return response.text
    
    except errors.ClientError as e:
        print(e)
    except errors.ServerError as e:
        print(e)