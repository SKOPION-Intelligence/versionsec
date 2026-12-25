# ClusterFuzzLite build environment. The base image already provides clang,
# libFuzzer and Atheris, which is why the fuzz harnesses are built here rather
# than in a plain GitHub runner: Atheris has no wheel for this platform and
# needs libFuzzer to build.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:a90e015e403ee65634d35172325978698c2547af67d04d1dc2fd92b621da8059

COPY . $SRC/versionsec
WORKDIR $SRC/versionsec
COPY .clusterfuzzlite/build.sh $SRC/build.sh
