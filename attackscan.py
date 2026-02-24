import re	
import sys
class LogScanner:
	def __init__(self, filename, minattempts):
		self.minattempts = minattempts
		self.filename = filename
		self.ips = {}
	def show_filename(self):
		print("The filename is:", self.filename)
	def add_ip(self,ip):	
		if ip in self.ips:
			self.ips[ip] += 1
		else:
			self.ips[ip] = 1
	def show_ips(self):
		print(self.ips)
	def read_file(self):
		try:
			with open(self.filename, "r", encoding ="utf-8") as f:
				for line in f:
					match = re.search(r"\d+\.\d+\.\d+\.\d+", line)
					if match:
						self.add_ip(match.group())
		except FileNotFoundError:
			print("File doesnt exist")
	def show_suspicious_ips(self):
		for ip, count in self.ips.items():
			if count >= self.minattempts:
				print("Suspicious IP detected:", ip)
if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("how to use: python attackscanner.py <filename> <min_attempts>")
        sys.exit(1)

    filename = sys.argv[1]

    try:
        min_attempts = int(sys.argv[2])
    except ValueError:
        print("Argument error; second argument must be a number")
        sys.exit(1)

    scanner = LogScanner(filename, min_attempts)
    scanner.read_file()
    scanner.show_suspicious_ips()

