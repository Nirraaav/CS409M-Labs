import os
import re
import sys
from collections import defaultdict, Counter

PATTERN = re.compile(r"^chall_([1-4])_code(\d*)\..+$")

def validate_structure(root_path: str, roll_number: str) -> bool:
    errors = []

    if not os.path.isdir(root_path):
        errors.append(f"Root path is not a directory: {root_path}")
        return _finish(errors)

    # New: enforce directory name to be <roll_number>_lab3_writeups
    expected_dirname = f"{roll_number}_lab4_writeups"
    actual_dirname = os.path.basename(os.path.normpath(root_path))
    if actual_dirname != expected_dirname:
        errors.append(
            f"Incorrect directory name: found '{actual_dirname}', expected '{expected_dirname}'."
        )

    try:
        root_items = sorted(os.listdir(root_path))
    except OSError as e:
        errors.append(f"Cannot list root directory: {e}")
        return _finish(errors)

    required_root = {"writeups.pdf", "code"}
    root_set = set(root_items)

    missing_root = required_root - root_set
    if missing_root:
        errors.append(f"Missing in root: {', '.join(sorted(missing_root))}")

    extra_root = root_set - required_root
    for item in sorted(extra_root):
        errors.append(f"Unexpected item in root: '{item}'")

    writeups_path = os.path.join(root_path, "writeups.pdf")
    code_dir = os.path.join(root_path, "code")

    if os.path.exists(writeups_path) and not os.path.isfile(writeups_path):
        errors.append("writeups.pdf exists but is not a regular file.")

    if not os.path.isdir(code_dir):
        return _finish(errors)

    try:
        code_items = sorted(os.listdir(code_dir))
    except OSError as e:
        errors.append(f"Cannot list code directory: {e}")
        return _finish(errors)

    ids_to_nums = defaultdict(list)
    seen_pairs = Counter()

    for name in code_items:
        path = os.path.join(code_dir, name)
        if os.path.isdir(path):
            errors.append(f"Unexpected subdirectory inside code/: '{name}'")
            continue

        m = PATTERN.match(name)
        if not m:
            errors.append(
                f"Invalid filename in code/: '{name}' "
                f"(expected chall_<id>_code<num>.<ext> with id in 1..4)"
            )
            continue

        id_str, num_str = m.groups()
        num = int(num_str) if num_str else None
        ids_to_nums[id_str].append(num)

        key = (id_str, num)
        seen_pairs[key] += 1

    for (id_str, num), cnt in seen_pairs.items():
        if cnt > 1:
            label = f"chall_{id_str}_code{'' if num is None else num}"
            errors.append(
                f"Duplicate implementations for {label} (multiple files with same id/num)."
            )

    for id_str, nums in sorted(ids_to_nums.items(), key=lambda x: int(x[0])):
        if None in nums:
            if len(nums) > 1:
                errors.append(
                    f"For chall_{id_str}: cannot mix an unnumbered file with numbered variants."
                )
            if nums.count(None) > 1:
                errors.append(
                    f"For chall_{id_str}: more than one unnumbered file found."
                )
            continue

        nums_sorted = sorted(nums)
        uniq_sorted = sorted(set(nums))
        if len(uniq_sorted) != len(nums_sorted):
            dupes = [n for n, c in Counter(nums_sorted).items() if c > 1]
            errors.append(
                f"For chall_{id_str}: duplicate numbers found: {', '.join(map(str, dupes))}."
            )

        if not uniq_sorted:
            continue

        if uniq_sorted[0] != 1:
            errors.append(
                f"For chall_{id_str}: numbering must start at 1 (found starts at {uniq_sorted[0]})."
            )

        expected = list(range(1, uniq_sorted[-1] + 1))
        missing = sorted(set(expected) - set(uniq_sorted))
        if missing:
            errors.append(
                f"For chall_{id_str}: missing numbers in sequence: {', '.join(map(str, missing))}."
            )

    return _finish(errors)


def _finish(errors):
    if errors:
        print("Directory structure is INVALID:\n")
        for e in errors:
            print(f"- {e}")
        return False
    else:
        print("Directory structure is VALID.")
        return True


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python validate_structure_lab4.py <path_to_directory> <roll_number>")
        sys.exit(1)
    root = sys.argv[1]
    roll = sys.argv[2]
    ok = validate_structure(root, roll)
    sys.exit(0 if ok else 1)

