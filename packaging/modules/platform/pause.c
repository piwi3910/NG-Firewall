/* Holds the network of a container while its programs come and go. With the
 * arguments wait ADDRESS PORT it ends once something answers there. */
#include <arpa/inet.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static void quit(int s) { (void)s; _exit(0); }
static void stop(int s) { (void)s; _exit(1); }
static void reap(int s) { (void)s; while (waitpid(-1, 0, WNOHANG) > 0); }

static int wait_for(const char *address, const char *port)
{
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(atoi(port)) };
	struct timeval limit = { .tv_sec = 3 };

	signal(SIGINT, stop);
	signal(SIGTERM, stop);
	if (inet_pton(AF_INET, address, &to.sin_addr) != 1)
		return 2;
	for (;; sleep(1)) {
		int s = socket(AF_INET, SOCK_STREAM, 0);

		if (s < 0)
			return 3;
		setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
		if (connect(s, (struct sockaddr *)&to, sizeof(to)) == 0)
			return 0;
		close(s);
	}
}

int main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "wait") == 0)
		return wait_for(argv[2], argv[3]);
	signal(SIGINT, quit);
	signal(SIGTERM, quit);
	signal(SIGCHLD, reap);
	for (;;)
		pause();
}
