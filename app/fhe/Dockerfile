# Serviço FHE da federação sobre a imagem do bbyor, que já traz o OpenFHE 1.2.4
# (openfhe-python 0.8.10), FastAPI e uvicorn. Construa antes a imagem do bbyor:
#   cd ~/bbyor && docker build -f docker/Dockerfile.node -t bbyor-node:dev .
ARG BASE=bbyor-node:dev
FROM ${BASE}
USER root
WORKDIR /srv
COPY servico.py /srv/servico.py
RUN mkdir -p /dados && chown -R 1000 /dados
USER 1000
ENV OMP_NUM_THREADS=1 FHE_DIR=/dados FHE_MEMBROS=3 FHE_BACKEND=openfhe FHE_FEDERACAO=federacao-sbrc
EXPOSE 8300
ENTRYPOINT []
CMD ["python", "-m", "uvicorn", "servico:app", "--host", "0.0.0.0", "--port", "8300"]
