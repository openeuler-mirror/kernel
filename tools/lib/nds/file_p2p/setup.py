# SPDX-License-Identifier: GPL-2.0
from setuptools import setup, Extension

nds_module = Extension(
    "nds",
    sources=["nds_api.c", "py_nds_api.c"],
    depends=[
        "nds_api.h",
        "nds_api_internal.h",
        "../../../include/uapi/linux/p2p_dev_uapi.h",
    ],
    extra_compile_args=["-Wall", "-Wextra", "-pthread", "-I../../../include/uapi"],
    extra_link_args=["-pthread"],
)

setup(
    name="nds",
    version="1.0",
    ext_modules=[nds_module],
)
