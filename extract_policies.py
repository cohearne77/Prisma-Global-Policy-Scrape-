#!/usr/bin/env python3
"""
Prisma SASE Global Policy Extraction Script

This script extracts global policies and their rules from Prisma SASE
using the Prisma SASE SDK and outputs them in YAML format.

Usage:
    python extract_policies.py --all                    # Extract all policies
    python extract_policies.py --path                   # Extract Path policies
    python extract_policies.py --qos                    # Extract QoS policies
    python extract_policies.py --nat                    # Extract NAT policies
    python extract_policies.py --ngfw                   # Extract NGFW Security policies
    python extract_policies.py --path --qos             # Extract multiple policy types
    python extract_policies.py --output-dir ./policies  # Specify output directory
"""

import argparse
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

try:
    import prisma_sase
except ImportError:
    print("ERROR: prisma-sase SDK not found. Please install it:")
    print("pip install prisma-sase")
    sys.exit(1)

try:
    import prisma_sase_settings as settings
except ImportError:
    print("ERROR: prisma_sase_settings.py not found. Please create it with your credentials.")
    sys.exit(1)


class PrismaPolicyExtractor:
    """Extract global policies from Prisma SASE"""

    def __init__(self, output_dir="output"):
        """Initialize the extractor with configuration"""
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)

        # Setup logging
        self.setup_logging()

        # Initialize SDK
        self.sdk = None
        self.authenticate()

    def setup_logging(self):
        """Configure logging"""
        log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        logging.basicConfig(
            level=getattr(logging, settings.LOG_LEVEL, logging.INFO),
            format=log_format,
            handlers=[
                logging.FileHandler(settings.LOG_FILE),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)

    def authenticate(self):
        """Authenticate with Prisma SASE API"""
        self.logger.info("Authenticating with Prisma SASE API...")

        try:
            # Initialize the SDK
            self.sdk = prisma_sase.API()

            # Authenticate using service account credentials
            auth_response = self.sdk.interactive.login_secret(
                client_id=settings.PRISMA_SASE_CLIENT_ID,
                client_secret=settings.PRISMA_SASE_CLIENT_SECRET,
                tsg_id=settings.PRISMA_SASE_TSG_ID
            )

            if not auth_response:
                raise Exception("Authentication failed - no response from API")

            self.logger.info("Authentication successful")
            if hasattr(self.sdk, 'tenant_name') and self.sdk.tenant_name:
                self.logger.info(f"Connected to tenant: {self.sdk.tenant_name}")

        except Exception as e:
            self.logger.error(f"Authentication failed: {str(e)}")
            raise

    def extract_path_policies(self):
        """Extract Path (SD-WAN) policies"""
        self.logger.info("Extracting Path policies...")

        try:
            # Get all network policy sets (Path policies)
            response = self.sdk.get.networkpolicysets()

            if not response.cgx_status:
                self.logger.error(f"Failed to retrieve path policies: {response.cgx_content}")
                return None

            policy_sets = response.cgx_content.get('items', [])
            self.logger.info(f"Found {len(policy_sets)} path policy sets")

            # Extract rules for each policy set
            all_policies = []
            for policy_set in policy_sets:
                policy_data = {
                    'id': policy_set.get('id'),
                    'name': policy_set.get('name'),
                    'description': policy_set.get('description'),
                    'default_policy': policy_set.get('default_policy'),
                    'clone_from': policy_set.get('clone_from'),
                    'rules': []
                }

                # Get rules for this policy set
                rules_response = self.sdk.get.networkpolicyrules(networkpolicyset_id=policy_set['id'])
                if rules_response.cgx_status:
                    rules = rules_response.cgx_content.get('items', [])
                    policy_data['rules'] = rules
                    self.logger.info(f"  Policy '{policy_set.get('name')}': {len(rules)} rules")

                all_policies.append(policy_data)

            return {
                'policy_type': 'path',
                'extracted_at': datetime.now(timezone.utc).isoformat(),
                'total_policy_sets': len(all_policies),
                'policy_sets': all_policies
            }

        except Exception as e:
            self.logger.error(f"Error extracting path policies: {str(e)}")
            return None

    def extract_qos_policies(self):
        """Extract QoS policies"""
        self.logger.info("Extracting QoS policies...")

        try:
            # Get all QoS policy sets
            response = self.sdk.get.prioritypolicysets()

            if not response.cgx_status:
                self.logger.error(f"Failed to retrieve QoS policies: {response.cgx_content}")
                return None

            policy_sets = response.cgx_content.get('items', [])
            self.logger.info(f"Found {len(policy_sets)} QoS policy sets")

            # Extract rules for each policy set
            all_policies = []
            for policy_set in policy_sets:
                policy_data = {
                    'id': policy_set.get('id'),
                    'name': policy_set.get('name'),
                    'description': policy_set.get('description'),
                    'default_rule': policy_set.get('default_rule'),
                    'rules': []
                }

                # Get rules for this policy set
                rules_response = self.sdk.get.prioritypolicyrules(prioritypolicyset_id=policy_set['id'])
                if rules_response.cgx_status:
                    rules = rules_response.cgx_content.get('items', [])
                    policy_data['rules'] = rules
                    self.logger.info(f"  Policy '{policy_set.get('name')}': {len(rules)} rules")

                all_policies.append(policy_data)

            return {
                'policy_type': 'qos',
                'extracted_at': datetime.now(timezone.utc).isoformat(),
                'total_policy_sets': len(all_policies),
                'policy_sets': all_policies
            }

        except Exception as e:
            self.logger.error(f"Error extracting QoS policies: {str(e)}")
            return None

    def extract_nat_policies(self):
        """Extract NAT policies"""
        self.logger.info("Extracting NAT policies...")

        try:
            # Get all NAT policy sets
            response = self.sdk.get.natpolicysets()

            if not response.cgx_status:
                self.logger.error(f"Failed to retrieve NAT policies: {response.cgx_content}")
                return None

            policy_sets = response.cgx_content.get('items', [])
            self.logger.info(f"Found {len(policy_sets)} NAT policy sets")

            # Extract rules for each policy set
            all_policies = []
            for policy_set in policy_sets:
                policy_data = {
                    'id': policy_set.get('id'),
                    'name': policy_set.get('name'),
                    'description': policy_set.get('description'),
                    'rules': []
                }

                # Get rules for this policy set
                rules_response = self.sdk.get.natpolicyrules(natpolicyset_id=policy_set['id'])
                if rules_response.cgx_status:
                    rules = rules_response.cgx_content.get('items', [])
                    policy_data['rules'] = rules
                    self.logger.info(f"  Policy '{policy_set.get('name')}': {len(rules)} rules")

                all_policies.append(policy_data)

            return {
                'policy_type': 'nat',
                'extracted_at': datetime.now(timezone.utc).isoformat(),
                'total_policy_sets': len(all_policies),
                'policy_sets': all_policies
            }

        except Exception as e:
            self.logger.error(f"Error extracting NAT policies: {str(e)}")
            return None

    def extract_ngfw_policies(self):
        """Extract NGFW Security policies"""
        self.logger.info("Extracting NGFW Security policies...")

        try:
            # Get all security policy sets
            response = self.sdk.get.ngfwsecuritypolicysets()

            if not response.cgx_status:
                self.logger.error(f"Failed to retrieve NGFW policies: {response.cgx_content}")
                return None

            policy_sets = response.cgx_content.get('items', [])
            self.logger.info(f"Found {len(policy_sets)} NGFW security policy sets")

            # Extract rules for each policy set
            all_policies = []
            for policy_set in policy_sets:
                policy_data = {
                    'id': policy_set.get('id'),
                    'name': policy_set.get('name'),
                    'description': policy_set.get('description'),
                    'rules': []
                }

                # Get rules for this policy set
                rules_response = self.sdk.get.ngfwsecuritypolicyrules(
                    ngfwsecuritypolicyset_id=policy_set['id']
                )
                if rules_response.cgx_status:
                    rules = rules_response.cgx_content.get('items', [])
                    policy_data['rules'] = rules
                    self.logger.info(f"  Policy '{policy_set.get('name')}': {len(rules)} rules")

                all_policies.append(policy_data)

            return {
                'policy_type': 'ngfw_security',
                'extracted_at': datetime.now(timezone.utc).isoformat(),
                'total_policy_sets': len(all_policies),
                'policy_sets': all_policies
            }

        except Exception as e:
            self.logger.error(f"Error extracting NGFW policies: {str(e)}")
            return None

    def save_to_yaml(self, data, filename):
        """Save data to YAML file"""
        if data is None:
            self.logger.warning(f"No data to save for {filename}")
            return

        filepath = self.output_dir / f"{filename}.yaml"

        try:
            with open(filepath, 'w') as f:
                yaml.dump(data, f, default_flow_style=False, sort_keys=False, width=120)

            self.logger.info(f"Successfully saved to {filepath}")

        except Exception as e:
            self.logger.error(f"Error saving to {filepath}: {str(e)}")

    def extract_all_policies(self):
        """Extract all policy types"""
        self.logger.info("=" * 60)
        self.logger.info("Starting extraction of all policies")
        self.logger.info("=" * 60)

        policies = {
            'path': self.extract_path_policies(),
            'qos': self.extract_qos_policies(),
            'nat': self.extract_nat_policies(),
            'ngfw': self.extract_ngfw_policies()
        }

        # Save each policy type to separate file
        for policy_type, data in policies.items():
            if data:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                filename = f"{policy_type}_policies_{timestamp}"
                self.save_to_yaml(data, filename)

        self.logger.info("=" * 60)
        self.logger.info("Policy extraction completed")
        self.logger.info("=" * 60)


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Extract Prisma SASE global policies',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )

    parser.add_argument('--all', action='store_true',
                        help='Extract all policy types')
    parser.add_argument('--path', action='store_true',
                        help='Extract Path (SD-WAN) policies')
    parser.add_argument('--qos', action='store_true',
                        help='Extract QoS policies')
    parser.add_argument('--nat', action='store_true',
                        help='Extract NAT policies')
    parser.add_argument('--ngfw', action='store_true',
                        help='Extract NGFW Security policies')
    parser.add_argument('--output-dir', default='output',
                        help='Output directory for YAML files (default: output)')

    args = parser.parse_args()

    # If no specific policy type is selected, show help
    if not any([args.all, args.path, args.qos, args.nat, args.ngfw]):
        parser.print_help()
        sys.exit(1)

    try:
        # Initialize extractor
        extractor = PrismaPolicyExtractor(output_dir=args.output_dir)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Extract based on arguments
        if args.all:
            extractor.extract_all_policies()
        else:
            if args.path:
                data = extractor.extract_path_policies()
                if data:
                    extractor.save_to_yaml(data, f"path_policies_{timestamp}")

            if args.qos:
                data = extractor.extract_qos_policies()
                if data:
                    extractor.save_to_yaml(data, f"qos_policies_{timestamp}")

            if args.nat:
                data = extractor.extract_nat_policies()
                if data:
                    extractor.save_to_yaml(data, f"nat_policies_{timestamp}")

            if args.ngfw:
                data = extractor.extract_ngfw_policies()
                if data:
                    extractor.save_to_yaml(data, f"ngfw_policies_{timestamp}")

        print(f"\nPolicy extraction completed. Check {args.output_dir}/ for output files.")

    except KeyboardInterrupt:
        print("\nExtraction interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\nERROR: {str(e)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
