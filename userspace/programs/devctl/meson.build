devctl_elf = executable('devctl.elf',
	sources : files('main.c', 'table.c'),
	c_args : userspace_c_args,
	include_directories : userspace_inc,
	dependencies : [identity_manager_dep, context_manager_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += devctl_elf
