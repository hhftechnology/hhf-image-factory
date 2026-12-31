#!/usr/bin/env python3
"""Evaluate a synthetic signing policy claim; never verify or create a signature."""
import argparse
import importlib.util
import json
import sys
from pathlib import Path

spec=importlib.util.spec_from_file_location("rescan",Path(__file__).with_name("independent-rescan.py"))
rescan=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rescan)
promotion, need=rescan.promotion,rescan.need

def rehearse_claim(claim, hosted_receipt, oci_receipt):
    # Inputs are synthetic policy data, not cryptographically verified certificate facts.
    policy=rescan.SIGNING
    expected={"issuer":policy["issuer"],"identity":policy["identity"],"workflow":policy["workflow"],
              "ref":policy["ref"],"environment":policy["environment"],"repository":rescan.hosted.REPO,
              "central_sha":hosted_receipt["central_sha"],"recipe_sha":hosted_receipt["recipe_sha"],
              "subject_digest":oci_receipt["index_sha256"],
              "platforms":{p["platform"]:p["manifest"] for p in oci_receipt["platforms"]}}
    need(hosted_receipt.get("publishable") is False and oci_receipt.get("publishable") is False
         and hosted_receipt["index_sha256"]==oci_receipt["index_sha256"]
         and hosted_receipt["recipe_sha"]==oci_receipt["recipe_commit"],"signing rehearsal receipt differs")
    need(isinstance(claim,dict) and claim==expected,"claim fails signing identity or subject policy")
    return {"policy_match":True,"signature_verified":False,"publishable":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--claim",required=True,type=Path)
    p.add_argument("--hosted-receipt",required=True,type=Path)
    p.add_argument("--oci-receipt",required=True,type=Path)
    a=p.parse_args()
    print(json.dumps(rehearse_claim(promotion.read_json(a.claim),promotion.read_json(a.hosted_receipt),
                                    promotion.read_json(a.oci_receipt)),indent=2))

if __name__=="__main__":
    try:
        main()
    except (ValueError,OSError,KeyError,TypeError,AttributeError) as error:
        print(f"Signing policy rehearsal refused: {error}",file=sys.stderr)
        sys.exit(1)
