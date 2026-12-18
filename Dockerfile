# Image with the whole planted corpus (cbom-corpus:test), for image-scanning tools.
# A JRE is installed so the image has a real JDK java.security (used by theia's
# javasecurity plugin); findings outside /corpus are reported as base-image noise.
FROM alpine:3.22
RUN apk add --no-cache openjdk21-jre-headless
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk
COPY . /corpus/
WORKDIR /corpus
CMD ["sh", "-c", "ls -R /corpus"]
