FROM debian:bullseye-slim

RUN apt-get update && apt-get install -y openssh-server && rm -rf /var/lib/apt/lists/*

# Weak password for root — intentional misconfiguration
RUN echo 'root:password123' | chpasswd

# Intentional misconfigurations:
# - Root login allowed
# - Password authentication enabled (no key required)
# - Banner reveals OS info
RUN mkdir /var/run/sshd
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config
RUN sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config
RUN echo "Banner /etc/ssh/banner" >> /etc/ssh/sshd_config
RUN echo "Debian GNU/Linux — Unauthorized access prohibited" > /etc/ssh/banner

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]