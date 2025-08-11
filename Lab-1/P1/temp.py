for i in range(1, 18):
    print(f"""\\begin{{figure}}[h]
    \\centering
    \\includegraphics[width=0.9\\textwidth]{{P1/Images/image-{i}.png}}
    \\caption{{Testing letter-by-letter guesses in the crib-dragging process (Step {i}).}}
\\end{{figure}}
""")
