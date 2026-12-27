#!/usr/bin/env python3
"""Select a bounded diagnostic subset AFTER the canonical approved-source routing.

This is not a certificate and is never used by the mandatory compatibility matrix.
"""
from __future__ import annotations

import argparse
import json
import sys

from live_join import ID, no_duplicates, require


def select(matrix, ids):
    require(type(matrix) is dict and type(matrix.get('include')) is list,
            'Expected canonical compatibility matrix')
    rows = matrix['include']
    require(all(type(row) is dict and type(row.get('id')) is str and ID.fullmatch(row['id']) for row in rows),
            'Invalid canonical target identity')
    by_id = {row['id']: row for row in rows}
    require(len(by_id) == len(rows), 'Duplicate canonical target identity')
    require(type(ids) is list and 1 <= len(ids) <= 8 and
            all(type(item) is str and ID.fullmatch(item) for item in ids),
            'Expected 1–8 exact target IDs')
    require(len(set(ids)) == len(ids), 'Duplicate diagnostic target')
    for item in ids:
        require(item in by_id, 'Unknown target: ' + item)
        row = by_id[item]
        require(row.get('scope') == 'client' and row.get('os') == 'linux' and
                row.get('arch') == 'x86_64' and row.get('runner') == 'ubuntu-24.04',
                'Diagnostic workflow supports only native Linux x64 client targets: ' + item)
    # Preserve the canonical source pin, Java selection and all other fields.
    return {'include': [by_id[item] for item in ids]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target-ids-json', required=True)
    args = parser.parse_args()
    require(len(args.target_ids_json.encode('utf-8')) <= 8192, 'Diagnostic target input too large')
    ids = json.loads(args.target_ids_json, object_pairs_hook=no_duplicates)
    result = select(json.load(sys.stdin, object_pairs_hook=no_duplicates), ids)
    print(json.dumps(result, separators=(',', ':')))


if __name__ == '__main__':
    main()
