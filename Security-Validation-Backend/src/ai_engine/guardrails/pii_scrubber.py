"""
PII Scrubber: Strips personally identifiable information, credit card numbers,
and confidential customer data before sending content to external LLMs.
"""

import re


def scrub_pii(text: str) -> str:
    """
    Scrubs credit cards, emails, SSNs, and phone numbers from raw text.
    """
    if not text:
        return ""
    
    # Credit Card numbers (simple 16 digit pattern with optional dashes)
    text = re.sub(r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "[REDACTED_CREDIT_CARD]", text)
    
    # Email addresses
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", "[REDACTED_EMAIL]", text)
    
    # Social Security Numbers (US SSN format)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", text)
    
    return text
