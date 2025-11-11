"""
Prisma SASE SDK Configuration Settings

This file loads configuration from environment variables (.env file).
Credentials are now stored securely in .env and not committed to version control.

To use:
1. Copy .env.example to .env
2. Edit .env with your actual service account details
3. The .env file is automatically excluded from git commits
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
env_path = Path(__file__).parent / '.env'
load_dotenv(dotenv_path=env_path)

# Service Account Configuration
PRISMA_SASE_CLIENT_ID = os.getenv('PRISMA_SASE_CLIENT_ID')
PRISMA_SASE_CLIENT_SECRET = os.getenv('PRISMA_SASE_CLIENT_SECRET')
PRISMA_SASE_TSG_ID = os.getenv('PRISMA_SASE_TSG_ID')

# API Configuration
PRISMA_SASE_REGION = os.getenv('PRISMA_SASE_REGION', 'americas')
PRISMA_SASE_API_URL = os.getenv('PRISMA_SASE_API_URL')  # Optional

# Logging Configuration
LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO')
LOG_FILE = os.getenv('LOG_FILE', 'prisma_policy_extract.log')

# Output Configuration
OUTPUT_DIRECTORY = os.getenv('OUTPUT_DIRECTORY', 'output')
OUTPUT_FORMAT = os.getenv('OUTPUT_FORMAT', 'yaml')

# Validate required settings
if not all([PRISMA_SASE_CLIENT_ID, PRISMA_SASE_CLIENT_SECRET, PRISMA_SASE_TSG_ID]):
    raise ValueError(
        "Missing required environment variables. "
        "Please copy .env.example to .env and configure your credentials."
    )
