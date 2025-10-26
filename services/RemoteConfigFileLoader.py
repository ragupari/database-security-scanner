import re
import paramiko
from typing import List

from CustomExceptions import InvalidSudoError


class RemoteConfigFileLoader:
    def __init__(self, host: str, username: str, password: str):
        self.host = host
        self.username = username
        self.password = password
        self.client = None

    def connect(self):
        """Establish SSH connection to remote host"""
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(self.host, username=self.username, password=self.password)
            print(f"connected to {self.host} as {self.username}")
        except Exception as e:
            print(e)
        

    def disconnect(self):
        """Close SSH connection"""
        if self.client:
            self.client.close()

    def find_config_files(self, keywords: List[str], search_paths: List[str] = ["/etc", "/var", "/usr/local"]):
        """Search for config files containing given keywords"""
        found_files = []

        for path in search_paths:
            for keyword in keywords:
                command = f"find {path} -type f -iname '*{keyword}*' 2>/dev/null"
                stdin, stdout, stderr = self.client.exec_command(command)
                results = stdout.read().decode().splitlines()
                found_files.extend(results)

        return list(set(found_files))  # remove duplicates

    def load_file_content(self, file_path: str, password: str = None, is_sudo_required: bool = False ) -> str:
        """Read file content from remote host"""
        try:
            if not is_sudo_required:
                command = f'cat "{file_path}"'
                stdin, stdout, stderr = self.client.exec_command(command)
            else:
                command = f'sudo cat "{file_path}"'
                stdin, stdout, stderr = self.client.exec_command(command, get_pty=True)
                stdin.write(password + "\n")
                stdin.flush()

            error = stderr.read().decode()
            output = stdout.read().decode()

            if re.search(r'No such file or directory', output):
                print(f"Remote file not found: {file_path}")
                raise FileNotFoundError(f"Remote file not found: {file_path}")
            
            if re.search(r'is not in the sudoers file', output):
                print(f"sudo did not work: {file_path}")
                raise InvalidSudoError(f"Sudo Failed, could not load file: {file_path}")
            
            if error:
                print(f"ERROR: {error.strip()}")
                raise Exception("Error occured during load_file_content")
            return output

        except FileNotFoundError as e:
            raise FileNotFoundError(f"Remote file not found: {file_path}")

        except Exception as e:
            raise Exception("Error occured during load_file_content")



# Example usage
# if __name__ == "__main__":
#     finder = None
#     try:
#         finder = RemoteConfigFileLoader(host="host_ip", username="username", )
#         finder.connect()

#         keywords = ["postgresql.conf", "pg_hba.conf", "my.cnf", "redis.conf"]
#         found_files = finder.find_config_files(keywords)

#         print("Found files:")
#         for f in found_files:
#             print(f)
#             print(finder.load_file_content(f, password="password"))
#     except Exception as e:
#         print(e)
#     finally:
#         if not finder:
#             finder.disconnect()
