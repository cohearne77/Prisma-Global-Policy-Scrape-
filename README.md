# Prisma SASE Global Policy Extractor

A Python script to extract global policies (including all rules) from Palo Alto Networks Prisma SD-WAN / SASE controllers using the official [Prisma SASE SDK](https://github.com/PaloAltoNetworks/prisma-sase-sdk-python).

## Features

- Extract multiple policy types:
  - Path (SD-WAN) policies
  - QoS (Priority) policies
  - NAT policies
  - NGFW Security policies
- Export policies and rules in YAML format
- Command-line arguments to select specific policy types
- Timestamped output files for version tracking
- Comprehensive logging

## Prerequisites

- Python 3.7 or higher
- Prisma SASE Service Account credentials
- Access to Prisma SASE tenant

## Installation

1. Clone this repository:
```bash
git clone <repository-url>
cd Prisma-Global-Policy-Scrape-
```

2. Install required packages:
```bash
pip install -r requirements.txt
```

3. Configure your service account credentials:
   ```bash
   cp .env.example .env
   ```
   - Edit `.env` and add your service account details:
     - `PRISMA_SASE_CLIENT_ID`
     - `PRISMA_SASE_CLIENT_SECRET`
     - `PRISMA_SASE_TSG_ID` (Tenant Service Group ID)
     - `PRISMA_SASE_REGION` (americas, europe, or asia)

## Service Account Setup

To create a service account in Prisma SASE:

1. Log in to the Prisma SASE portal
2. Navigate to Settings > Service Accounts
3. Create a new service account with appropriate permissions
4. Copy the Client ID, Client Secret, and TSG ID
5. Add these credentials to `.env` file

## Usage

### Extract all policies:
```bash
python extract_policies.py --all
```

### Extract specific policy types:
```bash
# Extract Path policies only
python extract_policies.py --path

# Extract QoS policies only
python extract_policies.py --qos

# Extract NAT policies only
python extract_policies.py --nat

# Extract NGFW Security policies only
python extract_policies.py --ngfw
```

### Extract multiple specific policy types:
```bash
python extract_policies.py --path --qos
```

### Specify custom output directory:
```bash
python extract_policies.py --all --output-dir ./my-policies
```

## Output

The script generates timestamped YAML files in the `output/` directory (or your specified directory):

- `path_policies_YYYYMMDD_HHMMSS.yaml` - Path/SD-WAN policies
- `qos_policies_YYYYMMDD_HHMMSS.yaml` - QoS/Priority policies
- `nat_policies_YYYYMMDD_HHMMSS.yaml` - NAT policies
- `ngfw_policies_YYYYMMDD_HHMMSS.yaml` - NGFW Security policies

Each file contains:
- Policy metadata (name, description, ID)
- Complete rule sets for each policy
- Extraction timestamp
- Policy set statistics

## Logging

Logs are written to:
- Console (stdout)
- `prisma_policy_extract.log` file

Log level can be configured in the `.env` file.

## Security Notes

- Keep `.env` file secure and never commit it to version control
- The `.gitignore` file is configured to exclude `.env` and output files
- Store service account credentials securely
- Use appropriate access controls for exported policy files
- The `.env` file is automatically excluded from git commits

## Troubleshooting

### Authentication Issues
- Verify your service account credentials are correct
- Ensure the service account has read permissions for policies
- Check that the TSG ID matches your tenant

### API Errors
- Verify network connectivity to Prisma SASE API endpoints
- Check that you're using the correct region
- Review the log file for detailed error messages

### No Policies Found
- Verify policies exist in your tenant
- Check service account permissions
- Ensure you're connected to the correct tenant

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## License

This project is provided as-is for use with Palo Alto Networks Prisma SASE.

## Related Links

- [Prisma SASE SDK Documentation](https://github.com/PaloAltoNetworks/prisma-sase-sdk-python)
- [Prisma SASE API Documentation](https://docs.paloaltonetworks.com/prisma/prisma-access/prisma-access-cloud-managed-api)
- [Palo Alto Networks Developer Portal](https://developer.paloaltonetworks.com/)