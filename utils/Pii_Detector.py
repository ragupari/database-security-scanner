from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

def detect_pii(text: str) -> list[dict]:
    """
    Detect PII entities in a given text using Presidio Analyzer.
    
    Args:
        text (str): Input text to analyze
    
    Returns:
        list[dict]: Detected PII entities with type, value, and confidence score
    """
    # Initialize Analyzer engine
    # Config for spaCy model
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [
            {"lang_code": "en", "model_name": "en_core_web_sm"}
        ]
    })

    nlp_engine = provider.create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])

    # Run analysis (default language is English)
    results = analyzer.analyze(
        text=text,
        entities=[],     # empty = detect all supported entities
        language="en"
    )

    # Format results for easier consumption
    detections = []
    for r in results:
        detections.append({
            "entity_type": r.entity_type,
            "start": r.start,
            "end": r.end,
            "value": text[r.start:r.end],
            "score": r.score
        })

    return detections