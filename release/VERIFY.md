# Checking this folder against the release zip

`aar-0.1-release/` is the release zip aar-0.1-release-draft10-r16.zip unpacked, so it can be read here. The zip is the authoritative copy. To check that the two are the same:

    shasum -a 256 aar-0.1-release-draft10-r16.zip
    # 83485364047218fe23cd5fbd73251058f0983136052adf9101be832ea4ec0003
    mkdir check && unzip -q aar-0.1-release-draft10-r16.zip -d check
    diff -r check/aar-0.1-release release/aar-0.1-release && echo identical

The comparison covers file contents. Git does not keep file times or most permission bits, so those may differ.
