# Bonus #1 — code updater. Container image because the Python runtime has no git/gpg.
FROM public.ecr.aws/lambda/python:3.12

# AL2023-based image: dnf is microdnf. --allowerasing swaps gnupg2-minimal for full gnupg2 if present.
RUN PM=$(command -v dnf || command -v microdnf) \
    && $PM install -y git-core gnupg2-minimal \
    && $PM clean all \
    && git --version && gpg --version | head -1

# Lambda's filesystem is read-only except /tmp
ENV HOME=/tmp

COPY app.py ${LAMBDA_TASK_ROOT}/
# Trust root: one ASCII-armored public key per contributor, file name = contributor name.
COPY trusted_keys/ ${LAMBDA_TASK_ROOT}/trusted_keys/

CMD ["app.handler"]
