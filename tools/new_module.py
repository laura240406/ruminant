import os

module_name = input("name: ")
module_description = input("description: ")
magic = input("magic: ")
module_type = input("type: ")
module_target = input("target: ")

module = f'''

@module.register
class {module_name}Module(module.RuminantModule):
    desc = "{module_description}"

    @staticmethod
    def identify(buf: Buf, ctx={{}}) -> bool:
        return buf.peek({len(eval("b'" + magic + "'"))}) == b"{magic}"

    def chew(self) -> ruminant_types.JSON:
        meta: dict = {{}}
        meta["type"] = "{module_type}"

        return meta
'''

with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "ruminant", "modules", module_target + ".py"), "a") as f:
    f.write(module)
