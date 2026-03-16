FROM debian:bullseye-slim

# Install the OpenSSH server package
RUN apt-get update && apt-get install -y openssh-server && rm -rf /var/lib/apt/lists/*

# [VULN] Set a weak root password — makes brute-force trivial
RUN echo 'root:password123' | chpasswd

# Create the directory sshd needs to store its runtime PID file
RUN mkdir /var/run/sshd

# [VULN] Allow root to log in directly over SSH — gives attacker full system access immediately
RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config

# [VULN] Allow password-based login — no SSH key required, enables brute-force attacks
RUN sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config

# [VULN] Show a banner before login — reveals the OS to anyone who connects
RUN echo "Banner /etc/ssh/banner" >> /etc/ssh/sshd_config
RUN echo "Debian GNU/Linux — Unauthorized access prohibited" > /etc/ssh/banner

EXPOSE 22

# Start the SSH daemon in the foreground (-D keeps the container alive)
CMD ["/usr/sbin/sshd", "-D"]