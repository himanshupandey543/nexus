FROM openpolicyagent/opa:1.0.0
COPY nexus.rego /policy/nexus.rego
EXPOSE 80
CMD ["run", "--server", "--addr=0.0.0.0:80", "/policy/nexus.rego"]
