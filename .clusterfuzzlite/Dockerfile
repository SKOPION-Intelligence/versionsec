# ClusterFuzzLite build environment. The base image already provides clang,
# libFuzzer and Atheris, which is why the fuzz harnesses are built here rather
# than in a plain GitHub runner: Atheris has no wheel for this platform and
# needs libFuzzer to build.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d

COPY . $SRC/versionsec
WORKDIR $SRC/versionsec
COPY .clusterfuzzlite/build.sh $SRC/build.sh
